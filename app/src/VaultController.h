// SPDX-License-Identifier: MIT
#ifndef VAULTCONTROLLER_H
#define VAULTCONTROLLER_H

#include "BwApi.h"
#include "BwCrypto.h"
#include "BwVault.h"

#include <QFutureWatcher>
#include <QObject>
#include <QStringList>
#include <QTimer>
#include <QVariantList>
#include <bb/system/InvokeManager>

// What the pages see of the vault. Slow work (password hash, network, opening the vault) runs on a
// worker thread, one job at a time. Passwords, keys and vault contents never go to the log.
//
// Files in the app's own folder:
//   account.json  server, e-mail address, password settings, wrapped account key (as the server sends it)
//   vault.dat     the last download, encrypted with a key made from the account key
//   session.dat   the refresh token, encrypted the same way
//   pin.dat       only with a PIN set: the account key, encrypted with the PIN
class VaultController : public QObject
{
    Q_OBJECT
    // "setup" (nobody signed in), "locked" or "unlocked"
    Q_PROPERTY(QString state READ state NOTIFY stateChanged)
    // Sign-in step: "password", "code" (two-step) or "device" (code e-mailed for a new device)
    Q_PROPERTY(QString step READ step NOTIFY stepChanged)
    Q_PROPERTY(bool usesEmailCode READ usesEmailCode NOTIFY stepChanged)
    Q_PROPERTY(bool canEmailCode READ canEmailCode NOTIFY stepChanged)
    // The server ended the session: the saved vault still opens, syncing needs a new sign-in.
    Q_PROPERTY(bool sessionEnded READ sessionEnded NOTIFY sessionChanged)
    Q_PROPERTY(bool busy READ busy NOTIFY busyChanged)
    Q_PROPERTY(QString status READ status NOTIFY statusChanged)
    Q_PROPERTY(bool statusIsError READ statusIsError NOTIFY statusChanged)
    Q_PROPERTY(QString email READ email NOTIFY stateChanged)
    Q_PROPERTY(QString server READ server NOTIFY stateChanged)
    // [{ id, title, subtitle, favorite }] after search and filter
    Q_PROPERTY(QVariantList items READ items NOTIFY itemsChanged)
    Q_PROPERTY(QString summary READ summary NOTIFY itemsChanged)
    // The open item: [{ label, text, secret, shown, link, copyable }]
    Q_PROPERTY(QString itemTitle READ itemTitle NOTIFY fieldsChanged)
    Q_PROPERTY(QVariantList fields READ fields NOTIFY fieldsChanged)
    Q_PROPERTY(bool itemNeedsPassword READ itemNeedsPassword NOTIFY fieldsChanged)
    // The open item can be edited here: a login or a note that the user may change.
    Q_PROPERTY(bool canEdit READ canEdit NOTIFY fieldsChanged)
    // The edit page: { isNew, login, favorite, name, username, password, totp, uri, notes }
    Q_PROPERTY(bool editing READ editing NOTIFY editingChanged)
    Q_PROPERTY(QVariantMap draft READ draft NOTIFY editingChanged)
    Q_PROPERTY(int lockMinutes READ lockMinutes WRITE setLockMinutes NOTIFY lockMinutesChanged)
    Q_PROPERTY(bool pinSet READ pinSet NOTIFY pinChanged)
    Q_PROPERTY(QString pinStatus READ pinStatus NOTIFY pinChanged)
    Q_PROPERTY(bool inBackground READ inBackground NOTIFY inBackgroundChanged)
    Q_PROPERTY(QString logText READ logText NOTIFY logChanged)

public:
    explicit VaultController(QObject *parent = 0);
    ~VaultController();

    QString state() const { return m_state; }
    QString step() const { return m_step; }
    bool usesEmailCode() const { return m_codeByEmail; }
    bool canEmailCode() const { return m_canEmailCode && !m_codeByEmail; }
    bool sessionEnded() const { return m_sessionEnded; }
    bool busy() const { return m_job != 0; }
    QString status() const { return m_status; }
    bool statusIsError() const { return m_statusIsError; }
    QString email() const;
    QString server() const { return m_account.address; }
    QVariantList items() const { return m_items; }
    QString summary() const { return m_summary; }
    QString itemTitle() const { return m_itemTitle; }
    QVariantList fields() const { return m_fieldItems; }
    bool itemNeedsPassword() const { return m_itemNeedsPassword; }
    bool canEdit() const { return m_canEdit && !m_itemNeedsPassword; }
    bool editing() const { return m_editing; }
    QVariantMap draft() const;
    int lockMinutes() const { return m_lockMinutes; }
    void setLockMinutes(int minutes);
    bool pinSet() const { return m_pinSet; }
    QString pinStatus() const { return m_pinStatus; }
    bool inBackground() const { return m_backgroundSince != 0; }
    QString logText() const { return m_log.join("\n"); }

    Q_INVOKABLE void signIn(const QString &server, const QString &email, const QString &password);
    Q_INVOKABLE void sendCode(const QString &code);
    Q_INVOKABLE void emailCode(); // ask for the two-step code by e-mail
    Q_INVOKABLE void cancelSignIn();
    Q_INVOKABLE void unlock(const QString &password);
    // The master password works too; after a few wrong PINs it is the only way in.
    Q_INVOKABLE void unlockWithPin(const QString &pin);
    // While unlocked. True if it started; the result shows in pinStatus.
    Q_INVOKABLE bool setPin(const QString &pin, const QString &again);
    Q_INVOKABLE void removePin();
    Q_INVOKABLE void lock();
    Q_INVOKABLE void sync();
    // Removes the account, the saved vault and the session from the phone.
    Q_INVOKABLE void signOut();

    // kind: 0 all, 1 favorites, 2 logins, 3 everything else
    Q_INVOKABLE void setFilter(const QString &query, int kind);
    Q_INVOKABLE bool openItem(const QString &id);
    Q_INVOKABLE void closeItem();
    // The site of a web page shared from another app, once ("" if there is none).
    Q_INVOKABLE QString takeSite();
    Q_INVOKABLE void confirmPassword(const QString &password);
    Q_INVOKABLE void toggleField(int index);
    // Cleared from the clipboard after a minute if it is still there.
    Q_INVOKABLE bool copyField(int index);
    Q_INVOKABLE void openLink(int index);
    Q_INVOKABLE void startNew(bool login);
    Q_INVOKABLE void startEdit(); // the open item
    Q_INVOKABLE void cancelEdit();
    // Sends it to the server, then downloads the vault again. Ends the editing if it was saved.
    Q_INVOKABLE void saveEdit(const QString &name, const QString &username, const QString &password, const QString &totp,
                              const QString &uri, const QString &notes, bool favorite);
    Q_INVOKABLE QString newPassword(int length, bool symbols);
    Q_INVOKABLE bool copyLog();

Q_SIGNALS:
    void stateChanged();
    void stepChanged();
    void sessionChanged();
    void busyChanged();
    void statusChanged();
    void itemsChanged();
    void fieldsChanged();
    void editingChanged();
    void lockMinutesChanged();
    void pinChanged();
    void inBackgroundChanged();
    void logChanged();
    void signedIn();
    void siteShared();

private Q_SLOTS:
    void onJobDone();
    void onTick();
    void onBackground();
    void onForeground();
    void clearClipboard();
    void onInvoked(const bb::system::InvokeRequest &request);

private:
    struct Account {
        QString address; // as typed: "bitwarden.com", "https://..."
        bw::Server server;
        std::string email, salt, wrappedKey;
        bw::Kdf kdf;
    };
    // Kept between the password and the code; no password in it, but as valuable as one.
    struct Pending {
        Account account;
        std::string master, hash;
        void wipe() { bw::wipe(&master); bw::wipe(&hash); }
    };
    enum JobKind { JobSignIn, JobCode, JobEmailCode, JobUnlock, JobPinUnlock, JobSetPin, JobSync, JobSave, JobConfirm };
    struct Job {
        JobKind kind;
        int session; // compared with m_session: results from before a lock are thrown away
        bw::Device device;
        Pending pending;
        std::string password, code, folder;
        int provider;
        bool deviceCode;
        // results
        std::string error, note;
        bw::LoginResult login;
        bool emailSent, rejected, wrongPassword, pinUnusable, saveFailed;
        std::string pinFile;
        std::string saveId, saveJson;
        bool saved;
        bw::SymKey userKey;
        bw::Vault *vault;
        std::string refresh;
        int milliseconds;
        Job() : kind(JobSync), session(0), provider(-1), deviceCode(false), emailSent(false), rejected(false),
                wrongPassword(false), pinUnusable(false), saveFailed(false), saved(false), vault(0), milliseconds(0) {}
        ~Job();
    };
    static void run(Job *job);
    static void finishLogin(Job *job);
    static bool deriveKeys(Job *job);
    static void openSaved(Job *job);
    static bool renewSession(Job *job, std::string *access);
    static void download(Job *job, const std::string &access);

    Job *newJob(JobKind kind);
    void start(Job *job);
    void loadAccount();
    bool saveAccount(const Account &account);
    void setState(const QString &state);
    void setStep(const QString &step, bool byEmail, bool canEmail);
    void setStatus(const QString &text, bool error);
    void setSessionEnded(bool ended);
    void log(const QString &line);
    void setPinState(bool set, const QString &status);
    void forgetPin(const QString &status);
    void takeVault(Job *job);
    void reloadItem();
    void endEdit();
    void rebuildItems();
    void rebuildFields();
    QString fieldText(const bw::Field &field) const;
    void wipeFields();

    QString m_state, m_step, m_status;
    bool m_statusIsError, m_codeByEmail, m_canEmailCode, m_sessionEnded;
    Account m_account;
    Pending m_pending;
    qint64 m_pendingSince;
    bw::Device m_device;
    bw::SymKey m_userKey;
    bw::Vault *m_vault;
    Job *m_job;
    int m_session;
    QFutureWatcher<void> m_watcher;

    QString m_query;
    int m_kind;
    QString m_site; // shared from another app, waits for the vault to open
    QVariantList m_items;
    QString m_summary;

    std::string m_itemId;
    QString m_itemTitle;
    bool m_canEdit;
    bool m_editing;
    bw::Draft m_draft;
    bool m_itemNeedsPassword;
    std::vector<bw::Field> m_fields;
    std::vector<bool> m_shown;
    QVariantList m_fieldItems;
    qint64 m_codeStep;

    int m_lockMinutes;
    bool m_pinSet;
    QString m_pinStatus;
    qint64 m_backgroundSince;
    QTimer m_timer;
    QTimer m_clipboardTimer;
    QByteArray m_copied;
    QStringList m_log;
    bb::system::InvokeManager m_invoke;
};

#endif
