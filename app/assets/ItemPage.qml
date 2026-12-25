// SPDX-License-Identifier: MIT
import bb.cascades 1.4
import bb.system 1.2

Page {
    id: itemPage
    property bool showsItem: true // main.qml closes the item when this page is popped
    titleBar: TitleBar {
        title: _vault.itemTitle
    }
    shortcuts: [
        Shortcut { key: "e"; onTriggered: if (_vault.canEdit && !_vault.busy && !_vault.sessionEnded) _vault.startEdit() }
    ]
    actions: [
        ActionItem {
            title: qsTr("Edit")
            imageSource: "asset:///images/ic_edit.png"
            ActionBar.placement: ActionBarPlacement.OnBar
            enabled: _vault.canEdit && !_vault.busy && !_vault.sessionEnded
            onTriggered: _vault.startEdit()
        }
    ]
    attachedObjects: [
        SystemToast {
            id: toast
        }
    ]
    function fill() {
        model.clear();
        var fields = _vault.fields;
        for (var i = 0; i < fields.length; ++i)
            model.append(fields[i]);
    }
    Container {
        Container {
            visible: _vault.itemNeedsPassword
            leftPadding: ui.du(3)
            rightPadding: ui.du(3)
            topPadding: ui.du(3)
            Label {
                multiline: true
                text: qsTr("This item asks for your master password before it opens.")
            }
            TextField {
                id: password
                hintText: qsTr("Master password")
                inputMode: TextFieldInputMode.Password
                input.submitKey: SubmitKey.Submit
                input.onSubmitted: itemPage.confirm()
            }
            Button {
                horizontalAlignment: HorizontalAlignment.Fill
                text: qsTr("Open")
                enabled: !_vault.busy
                onClicked: itemPage.confirm()
            }
            Label {
                visible: _vault.status != ""
                text: _vault.status
                multiline: true
                textStyle.color: _vault.statusIsError ? Color.Red : Color.Gray
            }
        }
        Label {
            visible: !_vault.itemNeedsPassword
            text: qsTr("Tap a line to copy it. It is cleared from the clipboard after a minute.")
            multiline: true
            textStyle.base: SystemDefaults.TextStyles.SmallText
            textStyle.color: Color.Gray
        }
        ListView {
            id: list
            visible: !_vault.inBackground && !_vault.itemNeedsPassword
            dataModel: ArrayDataModel {
                id: model
            }
            listItemComponents: [
                ListItemComponent {
                    type: ""
                    Container {
                        id: row
                        topPadding: ui.du(1.5)
                        leftPadding: ui.du(2)
                        rightPadding: ui.du(2)
                        Label {
                            text: ListItemData.label
                            textStyle.base: SystemDefaults.TextStyles.SmallText
                            textStyle.color: Color.Gray
                            bottomMargin: 0
                        }
                        Container {
                            layout: StackLayout {
                                orientation: LayoutOrientation.LeftToRight
                            }
                            Label {
                                text: ListItemData.text
                                multiline: true
                                // Passwords may contain anything: never treat it as markup.
                                textFormat: TextFormat.Plain
                                verticalAlignment: VerticalAlignment.Center
                                layoutProperties: StackLayoutProperties {
                                    spaceQuota: 1
                                }
                            }
                            Button {
                                visible: ListItemData.secret
                                text: ListItemData.shown ? qsTr("Hide") : qsTr("Show")
                                preferredWidth: ui.du(16)
                                verticalAlignment: VerticalAlignment.Center
                                onClicked: row.ListItem.view.toggleAt(row.ListItem.indexPath[0])
                            }
                            Button {
                                visible: ListItemData.link
                                text: qsTr("Open")
                                preferredWidth: ui.du(16)
                                verticalAlignment: VerticalAlignment.Center
                                onClicked: row.ListItem.view.openAt(row.ListItem.indexPath[0])
                            }
                        }
                        Divider {
                        }
                    }
                }
            ]
            function toggleAt(i) {
                _vault.toggleField(i);
            }
            function openAt(i) {
                _vault.openLink(i);
            }
            onTriggered: {
                if (_vault.copyField(indexPath[0])) {
                    toast.body = qsTr("%1 copied").arg(model.data(indexPath).label);
                    toast.show();
                }
            }
        }
    }
    function detach() {
        _vault.fieldsChanged.disconnect(itemPage.fill);
    }
    function confirm() {
        _vault.confirmPassword(password.text);
        password.text = "";
    }
    onCreationCompleted: {
        _vault.fieldsChanged.connect(itemPage.fill);
        itemPage.fill();
    }
}
