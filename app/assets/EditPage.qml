// SPDX-License-Identifier: MIT
// Shown in a sheet, so a swipe back cannot throw the text away. The fields are filled by load().
import bb.cascades 1.4

Page {
    id: editPage
    property bool login: true
    property bool isNew: true
    // What each field showed after load(). A field may show a value differently (line breaks); if the
    // user did not touch it, the original goes back, not what the field made of it.
    property variant shown

    titleBar: TitleBar {
        title: editPage.isNew ? (editPage.login ? qsTr("New login") : qsTr("New note")) : (editPage.login ? qsTr("Edit login") : qsTr("Edit note"))
        dismissAction: ActionItem {
            title: qsTr("Cancel")
            enabled: !_vault.busy
            onTriggered: _vault.cancelEdit()
        }
        acceptAction: ActionItem {
            title: qsTr("Save")
            enabled: !_vault.busy
            onTriggered: editPage.save()
        }
    }

    function load() {
        var d = _vault.draft;
        login = d.login;
        isNew = d.isNew;
        showPassword.checked = false;
        favorite.checked = d.favorite;
        nameField.text = d.name;
        userField.text = d.username;
        passwordField.text = d.password;
        totpField.text = d.totp;
        uriField.text = d.uri;
        notesField.text = d.notes;
        shown = {
            "name": nameField.text,
            "username": userField.text,
            "password": passwordField.text,
            "totp": totpField.text,
            "uri": uriField.text,
            "notes": notesField.text
        };
    }
    function save() {
        var d = _vault.draft;
        var s = shown;
        function value(field, key) {
            return field.text == s[key] ? d[key] : field.text;
        }
        _vault.saveEdit(value(nameField, "name"), value(userField, "username"), value(passwordField, "password"),
            value(totpField, "totp"), value(uriField, "uri"), value(notesField, "notes"), favorite.checked);
    }
    function forget() {
        shown = {};
        nameField.text = "";
        userField.text = "";
        passwordField.text = "";
        totpField.text = "";
        uriField.text = "";
        notesField.text = "";
    }

    ScrollView {
        // The minimised cover shows the screen; keep the item off it.
        visible: !_vault.inBackground
        Container {
            leftPadding: ui.du(3)
            rightPadding: ui.du(3)
            topPadding: ui.du(2)
            bottomPadding: ui.du(3)
            Label {
                visible: _vault.status != ""
                text: _vault.status
                multiline: true
                textStyle.color: _vault.statusIsError ? Color.Red : Color.Gray
            }
            ActivityIndicator {
                running: _vault.busy
                visible: _vault.busy
                horizontalAlignment: HorizontalAlignment.Center
                preferredWidth: ui.du(8)
                preferredHeight: ui.du(8)
            }
            Label {
                text: qsTr("Name")
            }
            TextField {
                id: nameField
                hintText: ""
                input.flags: TextInputFlag.SpellCheckOff | TextInputFlag.PredictionOff | TextInputFlag.AutoCorrectionOff
            }
            Container {
                visible: editPage.login
                Label {
                    text: qsTr("User name")
                }
                TextField {
                    id: userField
                    hintText: ""
                    input.flags: TextInputFlag.SpellCheckOff | TextInputFlag.PredictionOff | TextInputFlag.AutoCapitalizationOff | TextInputFlag.AutoCorrectionOff
                }
                Label {
                    text: qsTr("Password")
                }
                TextField {
                    id: passwordField
                    hintText: ""
                    inputMode: showPassword.checked ? TextFieldInputMode.Text : TextFieldInputMode.Password
                    input.flags: TextInputFlag.SpellCheckOff | TextInputFlag.PredictionOff | TextInputFlag.AutoCapitalizationOff | TextInputFlag.AutoCorrectionOff
                }
                CheckBox {
                    id: showPassword
                    text: qsTr("Show password")
                }
                CheckBox {
                    id: symbols
                    text: qsTr("Symbols in generated passwords")
                    checked: true
                }
                Button {
                    horizontalAlignment: HorizontalAlignment.Fill
                    text: qsTr("Generate a password")
                    enabled: !_vault.busy
                    onClicked: {
                        passwordField.text = _vault.newPassword(20, symbols.checked);
                        showPassword.checked = true;
                    }
                }
                Label {
                    text: qsTr("Web address")
                }
                TextField {
                    id: uriField
                    hintText: "https://"
                    inputMode: TextFieldInputMode.Url
                }
                Label {
                    text: qsTr("Key for one-time codes (optional)")
                }
                TextField {
                    id: totpField
                    hintText: ""
                    input.flags: TextInputFlag.SpellCheckOff | TextInputFlag.PredictionOff | TextInputFlag.AutoCapitalizationOff | TextInputFlag.AutoCorrectionOff
                }
            }
            Label {
                text: qsTr("Notes")
            }
            TextArea {
                id: notesField
                hintText: ""
                minHeight: ui.du(20)
                input.flags: TextInputFlag.SpellCheckOff | TextInputFlag.PredictionOff | TextInputFlag.AutoCorrectionOff
            }
            CheckBox {
                id: favorite
                text: qsTr("Favorite")
            }
            Label {
                multiline: true
                textStyle.base: SystemDefaults.TextStyles.SmallText
                textStyle.color: Color.Gray
                text: qsTr("Saved to your vault on the server, for all your devices. Needs a connection. If the vault locks while you are away from the app, unsaved text is lost.")
            }
        }
    }
}
