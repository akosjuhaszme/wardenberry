// SPDX-License-Identifier: MIT
import bb.cascades 1.4
import bb.system 1.2

NavigationPane {
    id: nav
    attachedObjects: [
        ComponentDefinition {
            id: itemPageDefinition
            source: "asset:///ItemPage.qml"
        },
        ComponentDefinition {
            id: aboutPageDefinition
            source: "asset:///AboutPage.qml"
        },
        ComponentDefinition {
            id: settingsPageDefinition
            source: "asset:///SettingsPage.qml"
        },
        Sheet {
            id: lockSheet
            peekEnabled: false
            content: LockPage {
                id: lockPage
                onCancelled: lockSheet.close()
            }
        },
        Sheet {
            id: editSheet
            peekEnabled: false
            content: EditPage {
                id: editPage
            }
        },
        QTimer {
            id: searchTimer
            singleShot: true
            interval: 200
            onTimeout: body.applyFilter()
        }
    ]
    onPopTransitionEnded: {
        if (page.showsItem) {
            page.detach();
            _vault.closeItem();
        }
        page.destroy();
    }

    Menu.definition: MenuDefinition {
        helpAction: HelpActionItem {
            title: qsTr("About")
            onTriggered: {
                var about = aboutPageDefinition.createObject();
                about.navPane = nav;
                nav.push(about);
            }
        }
        settingsAction: SettingsActionItem {
            onTriggered: {
                var settings = settingsPageDefinition.createObject();
                settings.navPane = nav;
                nav.push(settings);
            }
        }
        actions: [
            ActionItem {
                title: qsTr("Lock now")
                imageSource: "asset:///images/ic_lock.png"
                onTriggered: _vault.lock()
            }
        ]
    }

    Page {
        id: listPage
        titleBar: TitleBar {
            title: "WardenBerry"
        }
        // The letters of the phone's own apps. They do not fire while a text field has focus.
        shortcuts: [
            Shortcut { key: "s"; onTriggered: search.requestFocus() },
            Shortcut { key: "t"; onTriggered: list.scrollToPosition(ScrollPosition.Beginning, ScrollAnimation.Smooth) },
            Shortcut { key: "b"; onTriggered: list.scrollToPosition(ScrollPosition.End, ScrollAnimation.Smooth) },
            // C: new login, R: sync, L: lock.
            Shortcut { key: "c"; onTriggered: if (_vault.state == "unlocked" && !_vault.busy && !_vault.sessionEnded) _vault.startNew(true) },
            Shortcut { key: "r"; onTriggered: if (_vault.state == "unlocked" && !_vault.busy && !_vault.sessionEnded) _vault.sync() },
            Shortcut { key: "l"; onTriggered: if (_vault.state == "unlocked") _vault.lock() }
        ]
        actions: [
            ActionItem {
                title: qsTr("Sync")
                imageSource: "asset:///images/ic_refresh.png"
                ActionBar.placement: ActionBarPlacement.OnBar
                enabled: !_vault.busy && !_vault.sessionEnded
                onTriggered: _vault.sync()
            },
            ActionItem {
                title: qsTr("New login")
                imageSource: "asset:///images/ic_add.png"
                ActionBar.placement: ActionBarPlacement.Signature
                enabled: !_vault.busy && !_vault.sessionEnded
                onTriggered: _vault.startNew(true)
            },
            ActionItem {
                title: qsTr("New note")
                imageSource: "asset:///images/ic_note.png"
                ActionBar.placement: ActionBarPlacement.InOverflow
                enabled: !_vault.busy && !_vault.sessionEnded
                onTriggered: _vault.startNew(false)
            }
        ]
        Container {
            id: body
            function applyFilter() {
                _vault.setFilter(search.text, kinds.selectedIndex);
            }
            function fill() {
                model.clear();
                var items = _vault.items;
                for (var i = 0; i < items.length; ++i)
                    model.append(items[i]);
            }
            Container {
                topPadding: ui.du(1)
                leftPadding: ui.du(1)
                rightPadding: ui.du(1)
                TextField {
                    id: search
                    hintText: qsTr("Search")
                    clearButtonVisible: true
                    input.flags: TextInputFlag.SpellCheckOff | TextInputFlag.PredictionOff | TextInputFlag.AutoCapitalizationOff | TextInputFlag.AutoCorrectionOff
                    onTextChanging: searchTimer.start()
                }
                SegmentedControl {
                    id: kinds
                    Option {
                        text: qsTr("All")
                        selected: true
                    }
                    Option {
                        text: qsTr("Favorites")
                    }
                    Option {
                        text: qsTr("Logins")
                    }
                    Option {
                        text: qsTr("Other")
                    }
                    onSelectedIndexChanged: body.applyFilter()
                }
                Label {
                    text: _vault.summary
                    textStyle.base: SystemDefaults.TextStyles.SmallText
                    textStyle.color: Color.Gray
                }
                Label {
                    visible: _vault.status != ""
                    text: _vault.status
                    multiline: true
                    textStyle.base: SystemDefaults.TextStyles.SmallText
                    textStyle.color: _vault.statusIsError ? Color.Red : Color.Gray
                }
                Button {
                    visible: _vault.sessionEnded
                    text: qsTr("Sign in again")
                    horizontalAlignment: HorizontalAlignment.Fill
                    onClicked: {
                        lockPage.prepare(true);
                        lockSheet.open();
                    }
                }
            }
            ListView {
                id: list
                // The minimised cover shows the screen; keep the vault off it.
                visible: !_vault.inBackground
                dataModel: ArrayDataModel {
                    id: model
                }
                listItemComponents: [
                    ListItemComponent {
                        type: ""
                        StandardListItem {
                            title: ListItemData.title
                            description: ListItemData.subtitle
                            status: ListItemData.favorite ? "\u2605" : ""
                        }
                    }
                ]
                onTriggered: {
                    if (_vault.openItem(model.data(indexPath).id))
                        nav.push(itemPageDefinition.createObject());
                }
            }
        }
    }
    function updateEditor() {
        if (_vault.editing) {
            editPage.load();
            editSheet.open();
        } else {
            editSheet.close();
            editPage.forget();
        }
    }
    // A web page was shared with the app: list its logins, after unlocking.
    function showSite() {
        if (_vault.state != "unlocked" || _vault.editing)
            return;
        var site = _vault.takeSite();
        if (site == "")
            return;
        while (nav.count() > 1)
            nav.pop();
        kinds.selectedIndex = 0;
        search.text = site;
        body.applyFilter();
    }
    function updateLock() {
        if (_vault.state == "unlocked") {
            if (lockSheet.opened)
                lockSheet.close();
            nav.showSite();
        } else {
            while (nav.count() > 1)
                nav.pop();
            search.text = "";
            lockPage.prepare(false);
            if (!lockSheet.opened)
                lockSheet.open();
        }
    }
    onCreationCompleted: {
        _vault.itemsChanged.connect(body.fill);
        _vault.editingChanged.connect(nav.updateEditor);
        _vault.stateChanged.connect(nav.updateLock);
        _vault.siteShared.connect(nav.showSite);
        body.fill();
        nav.updateLock();
    }
}
