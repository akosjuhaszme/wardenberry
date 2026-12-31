// SPDX-License-Identifier: MIT
import bb.cascades 1.4
import bb.system 1.2

Page {
    id: settingsPage
    property variant navPane // set by main.qml
    titleBar: TitleBar {
        title: qsTr("Settings")
    }
    attachedObjects: [
        ComponentDefinition {
            id: logPageDefinition
            source: "asset:///LogPage.qml"
        },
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
    ScrollView {
        Container {
            leftPadding: ui.du(3)
            rightPadding: ui.du(3)
            topPadding: ui.du(3)
            DropDown {
                title: qsTr("Lock the vault")
                Option {
                    text: qsTr("At once")
                    description: qsTr("whenever the app is minimised")
                    value: 0
                    selected: _vault.lockMinutes == 0
                }
                Option {
                    text: qsTr("After 1 minute")
                    value: 1
                    selected: _vault.lockMinutes == 1
                }
                Option {
                    text: qsTr("After 5 minutes")
                    value: 5
                    selected: _vault.lockMinutes == 5
                }
                Option {
                    text: qsTr("After 15 minutes")
                    value: 15
                    selected: _vault.lockMinutes == 15
                }
                onSelectedValueChanged: _vault.lockMinutes = selectedValue
            }
            Label {
                multiline: true
                text: qsTr("Counted from when you minimise the app. Closing the app always locks it.")
                textStyle.base: SystemDefaults.TextStyles.SmallText
            }
            Header {
                title: qsTr("PIN")
            }
            Label {
                multiline: true
                text: _vault.pinSet ? qsTr("A PIN opens the vault on this phone. After 5 wrong tries your master password is needed.")
                    : qsTr("Open the vault on this phone with a PIN instead of your master password.")
            }
            TextField {
                id: newPin
                hintText: qsTr("New PIN, at least 6 characters")
                inputMode: TextFieldInputMode.Password
            }
            TextField {
                id: repeatPin
                hintText: qsTr("New PIN again")
                inputMode: TextFieldInputMode.Password
            }
            Button {
                horizontalAlignment: HorizontalAlignment.Fill
                text: _vault.pinSet ? qsTr("Change PIN") : qsTr("Set PIN")
                enabled: !_vault.busy
                onClicked: {
                    if (_vault.setPin(newPin.text, repeatPin.text)) {
                        newPin.text = "";
                        repeatPin.text = "";
                    }
                }
            }
            Button {
                visible: _vault.pinSet
                horizontalAlignment: HorizontalAlignment.Fill
                text: qsTr("Turn off PIN")
                enabled: !_vault.busy
                onClicked: _vault.removePin()
            }
            Label {
                visible: _vault.pinStatus != ""
                text: _vault.pinStatus
                multiline: true
            }
            Label {
                multiline: true
                text: qsTr("A PIN is weaker than your master password: someone who copies this app's files off the phone can try PINs without the 5-try limit. Letters and more characters help. Items that ask for the master password still do.")
                textStyle.base: SystemDefaults.TextStyles.SmallText
            }
            Header {
                title: qsTr("Account")
            }
            Label {
                text: _vault.email + "\n" + _vault.server
                multiline: true
            }
            Button {
                horizontalAlignment: HorizontalAlignment.Fill
                text: qsTr("Sign out")
                enabled: !_vault.busy
                onClicked: signOutDialog.show()
            }
            Header {
                topMargin: ui.du(3)
                title: qsTr("Problem report")
            }
            Button {
                text: qsTr("Open the log")
                horizontalAlignment: HorizontalAlignment.Fill
                onClicked: settingsPage.navPane.push(logPageDefinition.createObject())
            }
        }
    }
}
