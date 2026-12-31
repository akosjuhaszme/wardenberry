// SPDX-License-Identifier: MIT
import bb.cascades 1.4

Page {
    id: aboutPage
    property variant navPane // set by main.qml
    titleBar: TitleBar {
        title: qsTr("About")
    }
    attachedObjects: [
        ComponentDefinition {
            id: feedbackPageDefinition
            source: "asset:///FeedbackPage.qml"
        },
        Invocation {
            id: kofiInvoke
            query: InvokeQuery {
                uri: "https://ko-fi.com/akosjuhaszme"
                invokeTargetId: "sys.browser"
            }
        },
        Invocation {
            id: repoInvoke
            query: InvokeQuery {
                uri: "https://github.com/akosjuhaszme/wardenberry"
                invokeTargetId: "sys.browser"
            }
        }
    ]
    ScrollView {
        Container {
            leftPadding: ui.du(3)
            rightPadding: ui.du(3)
            topPadding: ui.du(3)
            bottomPadding: ui.du(3)
            Label {
                text: "WardenBerry"
                textStyle.base: SystemDefaults.TextStyles.BigText
                horizontalAlignment: HorizontalAlignment.Center
            }
            Label {
                text: qsTr("An unofficial client for Bitwarden® vaults on BlackBerry 10. Not made, endorsed or supported by Bitwarden, Inc.; Bitwarden is a trademark or registered trademark of Bitwarden, Inc. in the United States and/or other countries. Free software under the MIT licence. Uses Mbed TLS (Apache-2.0) and the Argon2 reference code (CC0 / Apache-2.0).")
                multiline: true
                horizontalAlignment: HorizontalAlignment.Center
                textStyle.textAlign: TextAlign.Center
            }
            Label {
                text: qsTr("This app can add and change logins and notes, but it cannot delete anything. Without your master password (or your PIN, if you set one) nobody can open the copy on this phone, not even you.")
                multiline: true
                horizontalAlignment: HorizontalAlignment.Center
                textStyle.textAlign: TextAlign.Center
                textStyle.fontWeight: FontWeight.Bold
            }
            Button {
                text: qsTr("Send feedback")
                horizontalAlignment: HorizontalAlignment.Center
                onClicked: aboutPage.navPane.push(feedbackPageDefinition.createObject())
            }
            Button {
                text: qsTr("Source code on GitHub")
                horizontalAlignment: HorizontalAlignment.Center
                onClicked: repoInvoke.trigger("bb.action.OPEN")
            }
            Divider {
            }
            Label {
                text: qsTr("Support the project")
                textStyle.base: SystemDefaults.TextStyles.TitleText
                horizontalAlignment: HorizontalAlignment.Center
            }
            Label {
                text: qsTr("If WardenBerry is useful to you, you can support its development on Ko-fi. Scan the code with another phone or open the link.")
                multiline: true
                horizontalAlignment: HorizontalAlignment.Center
                textStyle.textAlign: TextAlign.Center
            }
            ImageView {
                imageSource: "asset:///images/kofi_qr.png"
                horizontalAlignment: HorizontalAlignment.Center
                scalingMethod: ScalingMethod.AspectFit
                preferredWidth: 370
                preferredHeight: 370
            }
            Label {
                text: "ko-fi.com/akosjuhaszme"
                horizontalAlignment: HorizontalAlignment.Center
            }
            Button {
                text: qsTr("Open Ko-fi")
                horizontalAlignment: HorizontalAlignment.Center
                onClicked: kofiInvoke.trigger("bb.action.OPEN")
            }
        }
    }
}
