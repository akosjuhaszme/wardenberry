// SPDX-License-Identifier: MIT
#include "VaultController.h"

#include "BwPin.h"
#include "Json.h"
#include "PinVault.h"
#include "Totp.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QSettings>
#include <QUrl>
#include <QtConcurrentRun>
#include <bb/cascades/Application>
#include <bb/system/Clipboard>
#include <bb/system/InvokeRequest>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

static QString toQ(const std::string &s) { return QString::fromUtf8(s.data(), int(s.size())); }
static std::string toStd(const QString &s) { const QByteArray b = s.toUtf8(); return std::string(b.constData(), size_t(b.size())); }
static qint64 nowSeconds() { return qint64(time(0)); }

static const char *const AccountFile = "/account.json";
static const char *const VaultFile = "/vault.dat";
static const char *const SessionFile = "/session.dat";
static const char *const PinFile = "/pin.dat";
static const int MaxPinFailures = 5; // then the PIN is removed and only the master password opens
static const int PendingMinutes = 15; // how long a half-finished sign-in waits for its code

static bool readFile(const std::string &path, std::string *out)
{
    QFile f(toQ(path));
    if (!f.open(QIODevice::ReadOnly))
        return false;
    const QByteArray b = f.readAll();
    out->assign(b.constData(), size_t(b.size()));
    return true;
}

// Write next to the target, then rename, so a crash never leaves half a file.
static bool writeFile(const std::string &path, const std::string &data)
{
    const std::string temp = path + ".new";
    QFile f(toQ(temp));
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate))
        return false;
    chmod(temp.c_str(), 0600);
    const bool ok = f.write(data.data(), qint64(data.size())) == qint64(data.size()) && f.flush();
    f.close();
    if (!ok || ::rename(temp.c_str(), path.c_str()) != 0) {
        QFile::remove(toQ(temp));
        return false;
    }
    return true;
}

static bool fileKey(const bw::SymKey &userKey, pinvault::DataKey *key)
{
    key->valid = bw::localKey(userKey, key->bytes);
    return key->valid;
}

static bool readSealed(const std::string &path, const bw::SymKey &userKey, std::string *out)
{
    pinvault::DataKey key;
    std::string blob;
    return fileKey(userKey, &key) && readFile(path, &blob) && pinvault::open(key, blob, out) == pinvault::Ok;
}

static bool writeSealed(const std::string &path, const bw::SymKey &userKey, const std::string &data)
{
    pinvault::DataKey key;
    std::string blob;
    return fileKey(userKey, &key) && pinvault::seal(key, data, &blob) == pinvault::Ok && writeFile(path, blob);
}

static std::string newUuid()
{
    unsigned char b[16];
    if (!pinvault::randomBytes(b, sizeof b))
        return std::string();
    b[6] = (unsigned char)((b[6] & 0x0F) | 0x40);
    b[8] = (unsigned char)((b[8] & 0x3F) | 0x80);
    std::string out;
    for (int i = 0; i < 16; ++i) {
        char hex[3];
        snprintf(hex, sizeof hex, "%02x", b[i]);
        out += hex;
        if (i == 3 || i == 5 || i == 7 || i == 9)
            out += '-';
    }
    return out;
}

VaultController::Job::~Job()
{
    pending.wipe();
    bw::wipe(&password);
    bw::wipe(&code);
    bw::wipe(&refresh);
    bw::wipe(&login.accessToken);
    bw::wipe(&login.refreshToken);
    delete vault;
}

VaultController::VaultController(QObject *parent)
    : QObject(parent), m_state("setup"), m_step("password"), m_statusIsError(false), m_codeByEmail(false),
      m_canEmailCode(false), m_sessionEnded(false), m_pendingSince(0), m_vault(new bw::Vault), m_job(0), m_session(0),
      m_kind(0), m_canEdit(false), m_editing(false), m_itemNeedsPassword(false), m_codeStep(0), m_lockMinutes(5), m_pinSet(false), m_backgroundSince(0)
{
    log(QString("%1 %2 started").arg(QCoreApplication::applicationName(), QCoreApplication::applicationVersion()));
    QSettings settings;
    m_lockMinutes = qBound(0, settings.value("lock/minutes", 5).toInt(), 60);
    m_device.id = toStd(settings.value("device/id").toString());
    if (m_device.id.empty()) {
        m_device.id = newUuid();
        settings.setValue("device/id", toQ(m_device.id));
    }
    m_device.caFile = toStd(QDir::currentPath() + "/app/native/assets/cacert.pem");
    loadAccount();
    // The request that started the app arrives here too, once the event loop runs.
    connect(&m_invoke, SIGNAL(invoked(const bb::system::InvokeRequest &)),
            this, SLOT(onInvoked(const bb::system::InvokeRequest &)));
    connect(&m_watcher, SIGNAL(finished()), this, SLOT(onJobDone()));
    connect(&m_timer, SIGNAL(timeout()), this, SLOT(onTick()));
    m_timer.start(1000);
    m_clipboardTimer.setSingleShot(true);
    connect(&m_clipboardTimer, SIGNAL(timeout()), this, SLOT(clearClipboard()));
    bb::cascades::Application *app = bb::cascades::Application::instance();
    if (app) {
        connect(app, SIGNAL(thumbnail()), this, SLOT(onBackground()));
        connect(app, SIGNAL(invisible()), this, SLOT(onBackground()));
        connect(app, SIGNAL(asleep()), this, SLOT(onBackground()));
        connect(app, SIGNAL(fullscreen()), this, SLOT(onForeground()));
        connect(app, SIGNAL(awake()), this, SLOT(onForeground()));
    }
}

VaultController::~VaultController()
{
    if (m_job) {
        m_watcher.waitForFinished();
        delete m_job;
    }
    if (!m_copied.isEmpty())
        clearClipboard();
    m_pending.wipe();
    wipeFields();
    delete m_vault;
}

QString VaultController::email() const { return toQ(m_account.email); }

void VaultController::log(const QString &line)
{
    m_log.prepend(QTime::currentTime().toString("hh:mm:ss") + " " + line);
    while (m_log.size() > 200)
        m_log.removeLast();
    emit logChanged();
}

void VaultController::setState(const QString &state)
{
    if (m_state != state) {
        m_state = state;
        emit stateChanged();
    }
}

void VaultController::setStep(const QString &step, bool byEmail, bool canEmail)
{
    m_step = step;
    m_codeByEmail = byEmail;
    m_canEmailCode = canEmail;
    emit stepChanged();
}

void VaultController::setStatus(const QString &text, bool error)
{
    m_status = text;
    m_statusIsError = error;
    emit statusChanged();
}

void VaultController::setSessionEnded(bool ended)
{
    if (m_sessionEnded != ended) {
        m_sessionEnded = ended;
        emit sessionChanged();
    }
}

void VaultController::setLockMinutes(int minutes)
{
    minutes = qBound(0, minutes, 60);
    if (minutes == m_lockMinutes)
        return;
    m_lockMinutes = minutes;
    QSettings().setValue("lock/minutes", minutes);
    emit lockMinutesChanged();
}

void VaultController::loadAccount()
{
    std::string text;
    if (!readFile(toStd(QDir::homePath()) + AccountFile, &text))
        return;
    Json j;
    Account a;
    if (j.parse(text)) {
        a.address = toQ(j.get("server").str());
        a.email = j.get("email").str();
        a.salt = j.get("salt").str();
        a.wrappedKey = j.get("key").str();
        a.kdf.type = j.get("kdf").integer(-1);
        a.kdf.iterations = j.get("iterations").integer(0);
        a.kdf.memoryMb = j.get("memory").integer(0);
        a.kdf.parallelism = j.get("parallelism").integer(0);
    }
    if (a.wrappedKey.empty() || !bw::checkKdf(a.kdf).empty() || !bw::serverFor(toStd(a.address), &a.server).empty()) {
        log("account file unreadable: sign in again");
        return;
    }
    m_account = a;
    m_state = "locked";
    m_pinSet = QFile::exists(QDir::homePath() + PinFile);
    if (m_pinSet && QSettings().value("pin/failures", 0).toInt() >= MaxPinFailures)
        forgetPin(QString());
}

bool VaultController::saveAccount(const Account &a)
{
    char kdf[128];
    snprintf(kdf, sizeof kdf, "\"kdf\":%d,\"iterations\":%d,\"memory\":%d,\"parallelism\":%d", a.kdf.type, a.kdf.iterations,
             a.kdf.memoryMb, a.kdf.parallelism);
    return writeFile(toStd(QDir::homePath()) + AccountFile,
                     "{\"server\":" + Json::quote(toStd(a.address)) + ",\"email\":" + Json::quote(a.email)
                         + ",\"salt\":" + Json::quote(a.salt) + ",\"key\":" + Json::quote(a.wrappedKey) + "," + kdf + "}");
}

// --- worker thread -------------------------------------------------------------------------------

bool VaultController::deriveKeys(Job *job)
{
    if (!bw::masterKey(job->password, job->pending.account.salt, job->pending.account.kdf, &job->pending.master)) {
        job->error = "Not enough free memory for this account's password settings. Close other apps and try again.";
        return false;
    }
    return true;
}

// Without a readable copy the vault opens empty and the sync that follows fills it.
void VaultController::openSaved(Job *job)
{
    job->vault = new bw::Vault;
    std::string body;
    if (!readSealed(job->folder + VaultFile, job->userKey, &body) || !job->vault->open(body, job->userKey).empty())
        job->note = "no saved vault";
}

void VaultController::download(Job *job, const std::string &access)
{
    bw::Reply r = bw::sync(job->pending.account.server, job->device, access);
    job->rejected = r.rejected;
    job->error = r.error;
    if (!r.error.empty())
        return;
    bw::Vault *vault = new bw::Vault;
    job->error = vault->open(r.body, job->userKey);
    if (!job->error.empty()) {
        delete vault;
        return;
    }
    job->vault = vault;
    job->saveFailed = !writeSealed(job->folder + VaultFile, job->userKey, r.body)
        || !writeSealed(job->folder + SessionFile, job->userKey, job->refresh);
}

// After a sign-in answer: ask for a code, or unwrap the key and fetch the vault.
void VaultController::finishLogin(Job *job)
{
    if (job->login.state == bw::LoginNeedsCode && !job->login.offers(bw::ProviderAuthenticator)) {
        job->error = bw::sendEmailCode(job->pending.account.server, job->device, job->pending.account.email, job->pending.hash);
        job->emailSent = job->error.empty();
    }
    if (job->login.state != bw::LoginOk)
        return;
    job->pending.account.wrappedKey = job->login.wrappedUserKey;
    if (!bw::unwrapUserKey(job->pending.master, job->login.wrappedUserKey, &job->userKey)) {
        job->error = "Signed in, but this account's key is in a format that WardenBerry cannot open.";
        return;
    }
    job->refresh = job->login.refreshToken;
    download(job, job->login.accessToken);
}

bool VaultController::renewSession(Job *job, std::string *access)
{
    if (!readSealed(job->folder + SessionFile, job->userKey, &job->refresh) || job->refresh.empty()) {
        job->rejected = true;
        job->error = "Sign in again to sync.";
        return false;
    }
    std::string old = job->refresh;
    const bw::Reply r = bw::renew(job->pending.account.server, job->device, &job->refresh, access);
    job->rejected = r.rejected;
    job->error = r.error;
    // Keep a replaced token even if the next step fails: the old one may no longer work.
    if (r.error.empty() && job->refresh != old)
        writeSealed(job->folder + SessionFile, job->userKey, job->refresh);
    bw::wipe(&old);
    return r.error.empty();
}

void VaultController::run(Job *job)
{
    QElapsedTimer clock;
    clock.start();
    Account &a = job->pending.account;
    switch (job->kind) {
    case JobSignIn: {
        job->error = bw::prelogin(a.server, job->device, a.email, &a.kdf, &a.salt);
        if (!job->error.empty())
            break;
        QElapsedTimer kdfClock;
        kdfClock.start();
        if (!deriveKeys(job))
            break;
        job->note = toStd(QString("password hash: %1, %2 rounds, %3 ms").arg(a.kdf.type == bw::KdfArgon2id ? "Argon2id" : "PBKDF2")
                              .arg(a.kdf.iterations).arg(kdfClock.elapsed()));
        job->pending.hash = bw::serverHash(job->pending.master, job->password);
        job->login = bw::login(a.server, job->device, a.email, job->pending.hash, -1, "", "");
        finishLogin(job);
        break;
    }
    case JobCode:
        job->login = bw::login(a.server, job->device, a.email, job->pending.hash, job->deviceCode ? -1 : job->provider,
                               job->deviceCode ? "" : job->code, job->deviceCode ? job->code : "");
        finishLogin(job);
        break;
    case JobEmailCode:
        job->error = bw::sendEmailCode(a.server, job->device, a.email, job->pending.hash);
        job->emailSent = job->error.empty();
        break;
    case JobUnlock: {
        if (!deriveKeys(job))
            break;
        if (!bw::unwrapUserKey(job->pending.master, a.wrappedKey, &job->userKey)) {
            job->wrongPassword = true;
            job->error = "Wrong master password.";
            break;
        }
        openSaved(job);
        break;
    }
    case JobPinUnlock: {
        std::string file;
        const bw::PinResult r = readFile(job->folder + PinFile, &file) ? bw::pinOpen(file, job->password, &job->userKey)
                                                                     : bw::PinUnusable;
        job->wrongPassword = r == bw::PinWrong;
        job->pinUnusable = r == bw::PinUnusable;
        if (r == bw::PinOk)
            openSaved(job);
        break;
    }
    case JobSetPin:
        if (!bw::pinSeal(job->password, pinvault::calibrateIterations(1500, 100000, 3000000), job->userKey, &job->pinFile))
            job->error = "The PIN could not be set.";
        break;
    case JobSync: {
        std::string access;
        if (renewSession(job, &access))
            download(job, access);
        bw::wipe(&access);
        break;
    }
    case JobSave: {
        std::string access;
        if (renewSession(job, &access)) {
            const bw::Reply r = bw::saveItem(a.server, job->device, access, job->saveId, job->saveJson);
            job->saved = r.error.empty();
            job->rejected = r.rejected;
            job->error = r.error;
            if (job->saved)
                download(job, access);
        }
        bw::wipe(&access);
        break;
    }
    case JobConfirm:
        if (deriveKeys(job)) {
            bw::SymKey check;
            job->wrongPassword = !bw::unwrapUserKey(job->pending.master, a.wrappedKey, &check);
            if (job->wrongPassword)
                job->error = "Wrong master password.";
        }
        break;
    }
    bw::wipe(&job->password);
    job->milliseconds = int(clock.elapsed());
}

// --- main thread ---------------------------------------------------------------------------------

VaultController::Job *VaultController::newJob(JobKind kind)
{
    Job *job = new Job;
    job->kind = kind;
    job->session = m_session;
    job->device = m_device;
    job->folder = toStd(QDir::homePath());
    return job;
}

void VaultController::start(Job *job)
{
    m_job = job;
    emit busyChanged();
    m_watcher.setFuture(QtConcurrent::run(&VaultController::run, job));
}

void VaultController::signIn(const QString &server, const QString &email, const QString &password)
{
    if (busy())
        return;
    Account a;
    a.address = server.trimmed();
    a.email = bw::normalEmail(toStd(email));
    const std::string err = bw::serverFor(toStd(a.address), &a.server);
    if (!err.empty())
        return setStatus(toQ(err), true);
    if (a.email.find('@') == std::string::npos || password.isEmpty())
        return setStatus(tr("Enter your e-mail address and master password."), true);
    Job *job = newJob(JobSignIn);
    job->pending.account = a;
    job->password = toStd(password);
    setStatus(tr("Signing in…"), false);
    log("sign-in started");
    start(job);
}

void VaultController::sendCode(const QString &code)
{
    const QString digits = QString(code).remove(' ');
    if (busy() || m_step == "password")
        return;
    if (digits.isEmpty())
        return setStatus(tr("Enter the code."), true);
    Job *job = newJob(JobCode);
    job->pending = m_pending;
    job->code = toStd(digits);
    job->deviceCode = m_step == "device";
    job->provider = m_codeByEmail ? bw::ProviderEmail : bw::ProviderAuthenticator;
    setStatus(tr("Checking the code…"), false);
    start(job);
}

void VaultController::emailCode()
{
    if (busy() || m_step != "code")
        return;
    Job *job = newJob(JobEmailCode);
    job->pending = m_pending;
    setStatus(tr("Asking for an e-mail…"), false);
    start(job);
}

void VaultController::cancelSignIn()
{
    if (busy())
        return;
    m_pending.wipe();
    setStep("password", false, false);
    setStatus(QString(), false);
}

void VaultController::unlock(const QString &password)
{
    if (busy() || m_state != "locked" || password.isEmpty())
        return;
    Job *job = newJob(JobUnlock);
    job->pending.account = m_account;
    job->password = toStd(password);
    setStatus(tr("Unlocking…"), false);
    start(job);
}

void VaultController::unlockWithPin(const QString &pin)
{
    if (busy() || m_state != "locked" || !m_pinSet || pin.isEmpty())
        return;
    // Counted before the try, so closing the app in the middle does not give a free guess.
    QSettings settings;
    settings.setValue("pin/failures", settings.value("pin/failures", 0).toInt() + 1);
    settings.sync();
    Job *job = newJob(JobPinUnlock);
    job->password = toStd(pin);
    setStatus(tr("Unlocking…"), false);
    start(job);
}

bool VaultController::setPin(const QString &pin, const QString &again)
{
    if (busy() || m_state != "unlocked")
        return false;
    if (pin.length() < int(bw::PinMinLength)) {
        setPinState(m_pinSet, tr("The PIN needs at least %1 characters.").arg(int(bw::PinMinLength)));
        return false;
    }
    if (pin != again) {
        setPinState(m_pinSet, tr("The two PINs are different."));
        return false;
    }
    Job *job = newJob(JobSetPin);
    job->password = toStd(pin);
    job->userKey.enc = m_userKey.enc;
    job->userKey.mac = m_userKey.mac;
    setPinState(m_pinSet, tr("Setting the PIN…"));
    start(job);
    return true;
}

void VaultController::removePin()
{
    if (busy() || !m_pinSet)
        return;
    forgetPin(tr("The PIN is off."));
    log("PIN turned off");
}

void VaultController::setPinState(bool set, const QString &status)
{
    m_pinSet = set;
    m_pinStatus = status;
    emit pinChanged();
}

void VaultController::forgetPin(const QString &status)
{
    QFile::remove(QDir::homePath() + PinFile);
    QSettings().remove("pin/failures");
    setPinState(false, status);
}

void VaultController::sync()
{
    if (busy() || m_state != "unlocked")
        return;
    Job *job = newJob(JobSync);
    job->pending.account = m_account;
    job->userKey.enc = m_userKey.enc;
    job->userKey.mac = m_userKey.mac;
    setStatus(tr("Syncing…"), false);
    start(job);
}

void VaultController::confirmPassword(const QString &password)
{
    if (busy() || !m_itemNeedsPassword || password.isEmpty())
        return;
    Job *job = newJob(JobConfirm);
    job->pending.account = m_account;
    job->password = toStd(password);
    setStatus(tr("Checking…"), false);
    start(job);
}

void VaultController::takeVault(Job *job)
{
    delete m_vault;
    m_vault = job->vault;
    job->vault = 0;
    m_userKey.enc = job->userKey.enc;
    m_userKey.mac = job->userKey.mac;
    rebuildItems();
    reloadItem();
}

void VaultController::onJobDone()
{
    Job *job = m_job;
    m_job = 0;
    emit busyChanged();
    if (!job)
        return;
    const QString error = toQ(job->error);
    if (!job->note.empty())
        log(toQ(job->note));

    if (job->session != m_session) {
        // Locked, or signed out, while it ran. Signing out also removes what it may have written.
        if (m_state == "setup") {
            QFile::remove(QDir::homePath() + VaultFile);
            QFile::remove(QDir::homePath() + SessionFile);
        }
        setStatus(QString(), false);
        if (job->kind == JobSetPin)
            setPinState(m_pinSet, QString()); // locked before it was ready: nothing changed
        delete job;
        return;
    }

    if (job->kind == JobSignIn || job->kind == JobCode) {
        const bw::LoginState s = job->login.state;
        if (s == bw::LoginOk && job->vault) {
            const bool saved = saveAccount(job->pending.account) && !job->saveFailed;
            m_account = job->pending.account;
            m_pending.wipe();
            // The PIN opens the old account key; after a key change on the server that is of no use.
            if (m_userKey.enc != job->userKey.enc || m_userKey.mac != job->userKey.mac)
                forgetPin(QString());
            takeVault(job);
            setStep("password", false, false);
            setSessionEnded(false);
            if (m_backgroundSince != 0)
                m_backgroundSince = nowSeconds(); // finished while minimised: the lock timer starts now
            log(QString("signed in, %1 items, %2 not readable, %3 ms").arg(m_vault->items().size()).arg(m_vault->skipped()).arg(job->milliseconds));
            setStatus(saved ? QString() : tr("The vault could not be saved on the phone."), !saved);
            // Announce even if the state was "unlocked" already (new sign-in after the session ended).
            m_state = "unlocked";
            emit stateChanged();
            emit signedIn();
        } else if (s == bw::LoginNeedsCode || s == bw::LoginNeedsDeviceCode) {
            m_pending = job->pending;
            m_pendingSince = nowSeconds();
            const bool app = job->login.offers(bw::ProviderAuthenticator);
            if (s == bw::LoginNeedsDeviceCode)
                setStep("device", false, false);
            else
                setStep("code", !app, app && job->login.offers(bw::ProviderEmail));
            log(s == bw::LoginNeedsDeviceCode ? "new-device code needed" : app ? "two-step code needed" : "two-step code by e-mail needed");
            setStatus(error, !error.isEmpty());
        } else {
            const QString text = error.isEmpty() ? toQ(job->login.error) : error;
            log("sign-in failed: " + text);
            setStatus(text, true);
        }
    } else if (job->kind == JobEmailCode) {
        if (job->emailSent)
            setStep("code", true, false);
        setStatus(error, !error.isEmpty());
    } else if (job->kind == JobUnlock || job->kind == JobPinUnlock) {
        if (job->vault) {
            QSettings().remove("pin/failures");
            takeVault(job);
            if (m_backgroundSince != 0)
                m_backgroundSince = nowSeconds(); // finished while minimised: the lock timer starts now
            log(QString(job->kind == JobPinUnlock ? "unlocked with PIN, %1 items, %2 not readable, %3 ms"
                                                  : "unlocked, %1 items, %2 not readable, %3 ms").arg(m_vault->items().size()).arg(m_vault->skipped()).arg(job->milliseconds));
            setStatus(QString(), false);
            setState("unlocked");
            delete job;
            sync();
            return;
        }
        if (job->kind == JobPinUnlock) {
            const int left = MaxPinFailures - QSettings().value("pin/failures", 0).toInt();
            log(job->pinUnusable ? "PIN file unusable, removed" : "wrong PIN");
            if (job->pinUnusable || left <= 0) {
                forgetPin(QString());
                setStatus(job->pinUnusable ? tr("The PIN cannot be used any more. Enter your master password.")
                                           : tr("Too many wrong PINs. Enter your master password; you can set a new PIN in Settings."), true);
            } else {
                setStatus(left == 1 ? tr("Wrong PIN. One try left, then your master password is needed.")
                                    : tr("Wrong PIN. %1 tries left.").arg(left), true);
            }
        } else {
            log(job->wrongPassword ? QString("wrong master password") : "unlock failed: " + error);
            setStatus(error, true);
        }
    } else if (job->kind == JobSetPin) {
        if (!job->error.empty() || !writeFile(toStd(QDir::homePath()) + PinFile, job->pinFile)) {
            log("setting the PIN failed");
            setPinState(m_pinSet, tr("The PIN could not be set."));
        } else {
            QSettings().remove("pin/failures");
            log(QString("PIN set (%1 rounds), %2 ms").arg(pinvault::iterationsOf(job->pinFile.substr(0, pinvault::KeyFileSize))).arg(job->milliseconds));
            setPinState(true, tr("The PIN is on."));
        }
    } else if (job->kind == JobSync) {
        if (job->vault) {
            takeVault(job);
            setSessionEnded(false);
            log(QString("synced, %1 items, %2 not readable, %3 ms").arg(m_vault->items().size()).arg(m_vault->skipped()).arg(job->milliseconds));
            setStatus(job->saveFailed ? tr("Synced, but the vault could not be saved on the phone.")
                                      : tr("Synced at %1").arg(QTime::currentTime().toString("hh:mm")), job->saveFailed);
        } else {
            if (job->rejected)
                setSessionEnded(true);
            log("sync failed: " + error);
            setStatus(error, true);
        }
    } else if (job->kind == JobSave) {
        if (job->saved) {
            const bool synced = job->vault != 0;
            if (synced)
                takeVault(job);
            endEdit();
            log(QString("item saved, %1").arg(synced ? QString("synced, %1 ms").arg(job->milliseconds) : "sync failed: " + error));
            setStatus(synced ? tr("Saved") : tr("Saved on the server, but the new version could not be downloaded. Sync to see it."), !synced);
        } else {
            log("saving failed: " + error);
            setStatus(error, true);
        }
        if (job->rejected)
            setSessionEnded(true);
    } else if (job->kind == JobConfirm) {
        if (job->error.empty()) {
            m_itemNeedsPassword = false;
            rebuildFields();
        }
        setStatus(error, !error.isEmpty());
    }
    delete job;
}

void VaultController::lock()
{
    if (m_state != "unlocked")
        return;
    ++m_session;
    endEdit();
    closeItem();
    m_vault->clear();
    m_userKey.wipe();
    m_query.clear();
    rebuildItems();
    setStatus(QString(), false);
    setState("locked");
    log("locked");
}

void VaultController::signOut()
{
    ++m_session;
    endEdit();
    closeItem();
    m_vault->clear();
    m_userKey.wipe();
    m_pending.wipe();
    QFile::remove(QDir::homePath() + AccountFile);
    QFile::remove(QDir::homePath() + VaultFile);
    QFile::remove(QDir::homePath() + SessionFile);
    m_account = Account();
    m_query.clear();
    rebuildItems();
    forgetPin(QString());
    setSessionEnded(false);
    setStep("password", false, false);
    setStatus(QString(), false);
    setState("setup");
    log("signed out, saved vault removed");
}

void VaultController::onBackground()
{
    if (m_backgroundSince == 0) {
        m_backgroundSince = nowSeconds();
        emit inBackgroundChanged();
    }
    if (m_lockMinutes == 0)
        lock();
}

void VaultController::onForeground()
{
    if (m_backgroundSince == 0)
        return;
    if (nowSeconds() - m_backgroundSince >= qint64(m_lockMinutes) * 60)
        lock();
    m_backgroundSince = 0;
    emit inBackgroundChanged();
}

void VaultController::onTick()
{
    const qint64 now = nowSeconds();
    if (m_backgroundSince != 0 && now - m_backgroundSince >= qint64(m_lockMinutes) * 60)
        lock(); // also while it stays minimised
    if (m_step != "password" && !busy() && now - m_pendingSince >= PendingMinutes * 60) {
        cancelSignIn();
        setStatus(tr("The sign-in took too long. Start again."), true);
    }
    if (!m_itemNeedsPassword)
        for (size_t i = 0; i < m_fields.size(); ++i)
            if (m_fields[i].totp && m_codeStep != now / 15) { // code periods are multiples of 15 s in practice
                rebuildFields();
                break;
            }
}

// --- list ----------------------------------------------------------------------------------------

void VaultController::setFilter(const QString &query, int kind)
{
    if (query == m_query && kind == m_kind)
        return;
    m_query = query;
    m_kind = kind;
    rebuildItems();
}

void VaultController::onInvoked(const bb::system::InvokeRequest &request)
{
    if (request.action() != "bb.action.SHARE")
        return;
    // The browser sends the page's address as the uri, other apps send a text.
    const QByteArray data = request.data(), uri = request.uri().toEncoded();
    m_site = toQ(bw::siteOf(std::string(uri.constData(), size_t(uri.size()))));
    if (m_site.isEmpty())
        m_site = toQ(bw::siteOf(std::string(data.constData(), size_t(data.size()))));
    log(m_site.isEmpty() ? "share menu: no web address in it" : "share menu: web address received");
    if (m_site.isEmpty())
        setStatus(tr("There was no web address in what the other app shared."), true);
    else
        emit siteShared();
}

QString VaultController::takeSite()
{
    const QString site = m_site;
    m_site.clear();
    return site;
}

void VaultController::rebuildItems()
{
    m_items.clear();
    const std::string query = toStd(m_query);
    const std::vector<bw::Item> &all = m_vault->items();
    for (size_t i = 0; i < all.size(); ++i) {
        const bw::Item &it = all[i];
        if ((m_kind == 1 && !it.favorite) || (m_kind == 2 && it.type != bw::ItemLogin) || (m_kind == 3 && it.type == bw::ItemLogin)
            || !bw::matches(it, query))
            continue;
        QVariantMap m;
        m["id"] = toQ(it.id);
        m["title"] = toQ(it.name);
        m["subtitle"] = !it.subtitle.empty() ? toQ(it.subtitle) : it.type == bw::ItemNote ? tr("Note")
            : it.type == bw::ItemCard ? tr("Card") : it.type == bw::ItemIdentity ? tr("Identity")
            : it.type == bw::ItemSshKey ? tr("SSH key") : QString();
        m["favorite"] = it.favorite;
        m_items << m;
    }
    m_summary = m_items.size() == int(all.size()) ? tr("%1 items").arg(all.size()) : tr("%1 of %2 items").arg(m_items.size()).arg(all.size());
    if (m_vault->skipped() > 0)
        m_summary += tr(" · %1 cannot be read by this version").arg(m_vault->skipped());
    emit itemsChanged();
}

// --- one item ------------------------------------------------------------------------------------

void VaultController::wipeFields()
{
    for (size_t i = 0; i < m_fields.size(); ++i)
        bw::wipe(&m_fields[i].value);
    m_fields.clear();
    m_shown.clear();
    m_fieldItems.clear();
}

bool VaultController::openItem(const QString &id)
{
    const std::string wanted = toStd(id);
    const std::vector<bw::Item> &all = m_vault->items();
    for (size_t i = 0; i < all.size(); ++i) {
        if (all[i].id != wanted)
            continue;
        wipeFields();
        m_itemId = wanted;
        m_itemTitle = toQ(all[i].name);
        bw::Draft probe;
        m_canEdit = m_vault->draft(all[i], &probe);
        m_itemNeedsPassword = all[i].reprompt;
        m_fields = m_vault->fields(all[i]);
        m_shown.assign(m_fields.size(), false);
        rebuildFields();
        return true;
    }
    return false;
}

void VaultController::closeItem()
{
    wipeFields();
    m_itemId.clear();
    m_canEdit = false;
    m_itemTitle.clear();
    m_itemNeedsPassword = false;
    emit fieldsChanged();
}

// Spaces around what was typed are a slip; in a value that was there before they stay.
static std::string typed(const QString &text, const std::string &before)
{
    const std::string s = toStd(text);
    return s == before ? s : toStd(text.trimmed());
}

static bool totpAccount(const std::string &key, TotpAccount *a)
{
    if (key.compare(0, 10, "otpauth://") == 0)
        return parseOtpauth(key, a).empty();
    return base32Decode(key, &a->secret);
}

// After a new download: show the open item as it is now.
void VaultController::reloadItem()
{
    if (m_itemId.empty())
        return;
    const bool confirmed = !m_itemNeedsPassword;
    const std::vector<bool> shown = m_shown;
    if (!openItem(toQ(m_itemId))) {
        closeItem(); // deleted elsewhere
        return;
    }
    if (confirmed)
        m_itemNeedsPassword = false;
    if (shown.size() == m_shown.size())
        m_shown = shown;
    rebuildFields();
}

// --- editing -------------------------------------------------------------------------------------

QVariantMap VaultController::draft() const
{
    QVariantMap m;
    m["isNew"] = m_draft.id.empty();
    m["login"] = m_draft.type == bw::ItemLogin;
    m["favorite"] = m_draft.favorite;
    m["name"] = toQ(m_draft.name);
    m["username"] = toQ(m_draft.username);
    m["password"] = toQ(m_draft.password);
    m["totp"] = toQ(m_draft.totp);
    m["uri"] = toQ(m_draft.uri);
    m["notes"] = toQ(m_draft.notes);
    return m;
}

void VaultController::startNew(bool login)
{
    if (busy() || m_editing || m_state != "unlocked")
        return;
    m_draft.wipe();
    m_draft.type = login ? bw::ItemLogin : bw::ItemNote;
    m_draft.favorite = false;
    m_editing = true;
    setStatus(QString(), false);
    emit editingChanged();
}

void VaultController::startEdit()
{
    if (busy() || m_editing || m_state != "unlocked" || !canEdit())
        return;
    const std::vector<bw::Item> &all = m_vault->items();
    for (size_t i = 0; i < all.size(); ++i)
        if (all[i].id == m_itemId && m_vault->draft(all[i], &m_draft)) {
            m_editing = true;
            setStatus(QString(), false);
            emit editingChanged();
            return;
        }
}

void VaultController::cancelEdit()
{
    if (busy())
        return;
    endEdit();
    setStatus(QString(), false);
}

void VaultController::endEdit()
{
    m_draft.wipe();
    if (m_editing) {
        m_editing = false;
        emit editingChanged();
    }
}

void VaultController::saveEdit(const QString &name, const QString &username, const QString &password, const QString &totp,
                               const QString &uri, const QString &notes, bool favorite)
{
    if (busy() || !m_editing || m_state != "unlocked")
        return;
    bw::Draft d;
    d.id = m_draft.id;
    d.revision = m_draft.revision;
    d.type = m_draft.type;
    d.favorite = favorite;
    d.name = typed(name, m_draft.name);
    d.notes = toStd(notes);
    if (d.type == bw::ItemLogin) {
        d.username = toStd(username);
        d.password = toStd(password);
        d.totp = typed(totp, m_draft.totp);
        d.uri = typed(uri, m_draft.uri);
        TotpAccount a;
        if (!d.totp.empty() && d.totp != m_draft.totp && !totpAccount(d.totp, &a))
            return setStatus(tr("The key for one-time codes is not valid."), true);
    }
    Job *job = newJob(JobSave);
    const std::string now = toStd(QDateTime::currentDateTime().toUTC().toString("yyyy-MM-ddThh:mm:ss.zzz") + "Z");
    const std::string problem = m_vault->request(d, now, &job->saveJson);
    if (!problem.empty()) {
        delete job;
        return setStatus(toQ(problem), true);
    }
    job->saveId = d.id;
    job->pending.account = m_account;
    job->userKey.enc = m_userKey.enc;
    job->userKey.mac = m_userKey.mac;
    setStatus(tr("Saving…"), false);
    start(job);
}

QString VaultController::newPassword(int length, bool symbols)
{
    std::string p = bw::generatePassword(size_t(qBound(8, length, 64)), symbols);
    const QString out = toQ(p);
    bw::wipe(&p);
    return out;
}

QString VaultController::fieldText(const bw::Field &f) const
{
    if (!f.totp)
        return toQ(f.value);
    TotpAccount a;
    return totpAccount(f.value, &a) ? toQ(totp(a, nowSeconds())) : QString();
}

void VaultController::rebuildFields()
{
    m_codeStep = nowSeconds() / 15;
    m_fieldItems.clear();
    for (size_t i = 0; i < m_fields.size() && !m_itemNeedsPassword; ++i) {
        const bw::Field &f = m_fields[i];
        QVariantMap m;
        const QString text = fieldText(f);
        const bool hidden = f.secret && !f.totp && !m_shown[i];
        m["label"] = toQ(f.label);
        m["text"] = f.withheld ? tr("Hidden by the organization") : f.totp && text.isEmpty() ? tr("This kind of code is not supported")
            : hidden ? QString::fromUtf8("••••••••") : text;
        m["secret"] = f.secret && !f.totp && !f.withheld;
        m["shown"] = bool(m_shown[i]);
        m["link"] = f.link && (text.startsWith("https://", Qt::CaseInsensitive) || text.startsWith("http://", Qt::CaseInsensitive));
        m["copyable"] = !f.withheld && !text.isEmpty();
        m_fieldItems << m;
    }
    emit fieldsChanged();
}

void VaultController::toggleField(int i)
{
    if (m_itemNeedsPassword || i < 0 || i >= int(m_fields.size()))
        return;
    m_shown[size_t(i)] = !m_shown[size_t(i)];
    rebuildFields();
}

bool VaultController::copyField(int i)
{
    if (m_itemNeedsPassword || i < 0 || i >= int(m_fields.size()) || m_fields[size_t(i)].withheld)
        return false;
    const QByteArray text = fieldText(m_fields[size_t(i)]).toUtf8();
    if (text.isEmpty())
        return false;
    bb::system::Clipboard clipboard;
    clipboard.clear();
    if (!clipboard.insert("text/plain", text))
        return false;
    m_copied = text;
    m_clipboardTimer.start(60000);
    return true;
}

void VaultController::clearClipboard()
{
    bb::system::Clipboard clipboard;
    if (!m_copied.isEmpty() && clipboard.value("text/plain") == m_copied)
        clipboard.clear();
    m_copied.fill('\0');
    m_copied.clear();
}

void VaultController::openLink(int i)
{
    if (i < 0 || i >= m_fieldItems.size() || !m_fieldItems.at(i).toMap().value("link").toBool())
        return;
    bb::system::InvokeRequest request;
    request.setTarget("sys.browser");
    request.setAction("bb.action.OPEN");
    request.setUri(QUrl(toQ(m_fields[size_t(i)].value)));
    m_invoke.invoke(request);
}

bool VaultController::copyLog()
{
    bb::system::Clipboard clipboard;
    clipboard.clear();
    return clipboard.insert("text/plain", logText().toUtf8());
}
