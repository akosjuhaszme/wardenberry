// SPDX-License-Identifier: MIT
// Shown in a sheet: first to sign in (and enter a code), later to unlock the saved vault.
import bb.cascades 1.4
import bb.system 1.2

Page {
    id: lockPage
    signal cancelled()
    // Sign in again although an account is saved, because the server ended the session.
    property bool again: false
    property bool signInMode: again || _vault.state == "setup"
    property bool usePassword: false
    property bool pinMode: !signInMode && _vault.pinSet && !usePassword
    property bool codeMode: signInMode && _vault.step != "password"

    titleBar: TitleBar {
        title: !lockPage.signInMode ? qsTr("WardenBerry is locked") : lockPage.codeMode ? qsTr("Enter the code") : qsTr("Sign in")
        dismissAction: ActionItem {
            title: qsTr("Cancel")
            enabled: !_vault.busy && (lockPage.again || lockPage.codeMode)
            onTriggered: {
                _vault.cancelSignIn();
                codeField.text = "";
                if (lockPage.again && _vault.state == "unlocked") {
                    lockPage.again = false;
                    lockPage.cancelled();
                }
            }
        }
    }
    attachedObjects: [
        SystemDialog {
            id: signOutDialog
            title: qsTr("Sign out?")
            body: qsTr("This removes the account and the saved vault from this phone. Your vault on the server stays as it is.")
            confirmButton.label: qsTr("Sign out")
            cancelButton.label: qsTr("Cancel")
            onFinished: {
                if (value == SystemUiResult.ConfirmButtonSelection)
                    _vault.signOut();
            }
        }
    ]

    function prepare(signInAgain) {
        again = signInAgain;
        usePassword = false;
        password.text = "";
        pinField.text = "";
        codeField.text = "";
        if (signInAgain) {
            emailField.text = _vault.email;
            if (_vault.server == "bitwarden.com")
                serverBox.selectedIndex = 0;
            else if (_vault.server == "bitwarden.eu")
                serverBox.selectedIndex = 1;
            else {
                serverBox.selectedIndex = 2;
                serverField.text = _vault.server;
            }
        }
    }
    function submit() {
        if (_vault.busy)
            return;
        if (codeMode) {
            _vault.sendCode(codeField.text);
        } else if (signInMode) {
            var server = serverBox.selectedIndex == 0 ? "bitwarden.com" : serverBox.selectedIndex == 1 ? "bitwarden.eu" : serverField.text;
            _vault.signIn(server, emailField.text, password.text);
        } else if (pinMode) {
            _vault.unlockWithPin(pinField.text);
            pinField.text = "";
        } else {
            _vault.unlock(password.text);
        }
    }
    function finished() {
        again = false;
        password.text = "";
        codeField.text = "";
        cancelled();
    }
    function forgetPassword() {
        if (_vault.state == "unlocked") {
            password.text = "";
            pinField.text = "";
        }
    }

    ScrollView {
        Container {
            leftPadding: ui.du(3)
            rightPadding: ui.du(3)
            topPadding: ui.du(3)
            bottomPadding: ui.du(3)
            Container {
                visible: lockPage.signInMode && !lockPage.codeMode
                DropDown {
                    id: serverBox
                    title: qsTr("Server")
                    Option {
                        text: "bitwarden.com"
                        selected: true
                    }
                    Option {
                        text: "bitwarden.eu"
                    }
                    Option {
                        text: qsTr("Own server")
                    }
                }
                TextField {
                    id: serverField
                    visible: serverBox.selectedIndex == 2
                    hintText: "https://vault.example.com"
                    inputMode: TextFieldInputMode.Url
                }
                TextField {
                    id: emailField
                    hintText: qsTr("E-mail address")
                    inputMode: TextFieldInputMode.EmailAddress
                }
            }
            Label {
                visible: !lockPage.signInMode
                text: _vault.email
            }
            TextField {
                id: password
                visible: !lockPage.codeMode && !lockPage.pinMode
                hintText: qsTr("Master password")
                inputMode: TextFieldInputMode.Password
                input.submitKey: SubmitKey.Submit
                input.onSubmitted: lockPage.submit()
            }
            TextField {
                id: pinField
                visible: lockPage.pinMode
                hintText: qsTr("PIN")
                inputMode: TextFieldInputMode.Password
                input.submitKey: SubmitKey.Submit
                input.onSubmitted: lockPage.submit()
            }
            Label {
                visible: lockPage.codeMode
                multiline: true
                text: _vault.step == "device" ? qsTr("This phone is new to your account. Enter the code that the server sent to your e-mail address.")
                    : _vault.usesEmailCode ? qsTr("Enter the two-step code that the server sent to your e-mail address.")
                    : qsTr("Enter the 6-digit code from your authenticator app.")
            }
            TextField {
                id: codeField
                visible: lockPage.codeMode
                hintText: qsTr("Code")
                inputMode: TextFieldInputMode.NumbersAndPunctuation
                input.submitKey: SubmitKey.Submit
                input.onSubmitted: lockPage.submit()
            }
            Button {
                horizontalAlignment: HorizontalAlignment.Fill
                text: !lockPage.signInMode ? qsTr("Unlock") : lockPage.codeMode ? qsTr("Continue") : qsTr("Sign in")
                enabled: !_vault.busy
                onClicked: lockPage.submit()
            }
            Button {
                visible: lockPage.pinMode
                horizontalAlignment: HorizontalAlignment.Fill
                text: qsTr("Use master password")
                enabled: !_vault.busy
                onClicked: {
                    pinField.text = "";
                    lockPage.usePassword = true;
                }
            }
            Button {
                visible: lockPage.codeMode && _vault.canEmailCode
                horizontalAlignment: HorizontalAlignment.Fill
                text: qsTr("Send a code by e-mail instead")
                enabled: !_vault.busy
                onClicked: _vault.emailCode()
            }
            ActivityIndicator {
                running: _vault.busy
                visible: _vault.busy
                horizontalAlignment: HorizontalAlignment.Center
                preferredWidth: ui.du(8)
                preferredHeight: ui.du(8)
            }
            Label {
                visible: _vault.status != ""
                text: _vault.status
                multiline: true
                textStyle.color: _vault.statusIsError ? Color.Red : Color.Gray
            }
            Label {
                visible: lockPage.signInMode && !lockPage.codeMode
                multiline: true
                textStyle.base: SystemDefaults.TextStyles.SmallText
                textStyle.color: Color.Gray
                text: qsTr("An unofficial, read-only client for Bitwarden® vaults. It is not made or endorsed by Bitwarden, Inc. Your master password is only used on this phone and is never sent or saved.")
            }
            Button {
                visible: !lockPage.signInMode
                topMargin: ui.du(8)
                horizontalAlignment: HorizontalAlignment.Fill
                text: qsTr("Sign out")
                enabled: !_vault.busy
                onClicked: signOutDialog.show()
            }
        }
    }
    onCreationCompleted: {
        _vault.signedIn.connect(lockPage.finished);
        _vault.stateChanged.connect(lockPage.forgetPassword);
    }
}
