// SPDX-License-Identifier: MIT
import bb.cascades 1.4
import bb.system 1.2

Page {
    titleBar: TitleBar {
        title: qsTr("Settings")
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
        }
    }
}
