// SPDX-License-Identifier: MIT
#include "TlsHttp.h"
#include "VaultController.h"

#include <QTextCodec>
#include <QTimer>
#include <QtDeclarative/qdeclarative.h>
#include <bb/ApplicationInfo>
#include <bb/cascades/AbstractPane>
#include <bb/cascades/Application>
#include <bb/cascades/QmlDocument>

using namespace bb::cascades;

Q_DECL_EXPORT int main(int argc, char **argv)
{
    // Qt 4 reads C string literals as Latin-1 by default; our sources are UTF-8.
    QTextCodec::setCodecForCStrings(QTextCodec::codecForName("UTF-8"));
    QTextCodec::setCodecForTr(QTextCodec::codecForName("UTF-8"));
    Application app(argc, argv);
    QCoreApplication::setOrganizationName("WardenBerry");
    QCoreApplication::setApplicationName("WardenBerry");
    QCoreApplication::setApplicationVersion(bb::ApplicationInfo().version());
    tlsHttpGlobalInit();
    qmlRegisterType<QTimer>("bb.cascades", 1, 0, "QTimer");
    VaultController vault;
    QmlDocument *qml = QmlDocument::create("asset:///main.qml").parent(&app);
    qml->setContextProperty("_vault", &vault);
    AbstractPane *root = qml->createRootObject<AbstractPane>();
    Application::instance()->setScene(root);
    return Application::exec();
}
