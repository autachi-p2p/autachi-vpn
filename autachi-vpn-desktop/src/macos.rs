//! The name in the app menu, and opening network profiles and the app itself
//! from Finder. macOS doesn't pass them as arguments but sends Apple Events to
//! the running app. An `NSApplicationDelegate` would be simpler, but winit only
//! works with its own.

use crate::instance::OpenWindow;
use objc2::rc::Retained;
use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
use objc2_app_kit::NSApplicationWillFinishLaunchingNotification;
use objc2_foundation::{
    NSAppleEventDescriptor, NSAppleEventManager, NSNotification, NSNotificationCenter, NSObject,
    NSProcessInfo, ns_string,
};

/// `kCoreEventClass`, `kAEOpenDocuments`, `kAEReopenApplication` and
/// `keyDirectObject`.
const CORE_EVENT: u32 = u32::from_be_bytes(*b"aevt");
const OPEN_DOCUMENTS: u32 = u32::from_be_bytes(*b"odoc");
const REOPEN: u32 = u32::from_be_bytes(*b"rapp");
const DIRECT_OBJECT: u32 = u32::from_be_bytes(*b"----");

type OnOpen = Box<dyn Fn(OpenWindow)>;

define_class!(
    // SAFETY: NSObject has no subclassing requirements and `Delegate` doesn't
    // implement `Drop`.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = OnOpen]
    pub struct Delegate;

    impl Delegate {
        #[unsafe(method(launching:))]
        fn launching(&self, _notification: &NSNotification) {
            self.register();
        }

        #[unsafe(method(openDocuments:reply:))]
        fn open_documents(&self, event: &NSAppleEventDescriptor, _reply: &NSAppleEventDescriptor) {
            let Some(files) = event.paramDescriptorForKeyword(DIRECT_OBJECT) else {
                return;
            };
            // The list starts at 1.
            for index in 1..=files.numberOfItems() {
                let url = files.descriptorAtIndex(index).and_then(|file| file.fileURLValue());
                if let Some(path) = url.and_then(|url| url.path()) {
                    let file = Some(path.to_string().into());
                    (self.ivars())(OpenWindow { file });
                }
            }
        }

        #[unsafe(method(reopen:reply:))]
        fn reopen(&self, _event: &NSAppleEventDescriptor, _reply: &NSAppleEventDescriptor) {
            (self.ivars())(OpenWindow::default());
        }
    }
);

impl Delegate {
    fn register(&self) {
        let events = NSAppleEventManager::sharedAppleEventManager();
        for (selector, event) in [
            (sel!(openDocuments:reply:), OPEN_DOCUMENTS),
            (sel!(reopen:reply:), REOPEN),
        ] {
            // SAFETY: the methods above take the event and the reply.
            unsafe {
                events.setEventHandler_andSelector_forEventClass_andEventID(
                    self, selector, CORE_EVENT, event,
                );
            }
        }
    }
}

/// Makes the app menu say e.g. "About Autachi VPN". winit creates the menu when
/// the event loop starts and uses the process name, which is the file name of
/// the program by default.
pub fn set_menu_name() {
    NSProcessInfo::processInfo().setProcessName(ns_string!("Autachi VPN"));
}

/// Calls `on_open` for every opened file and when the user starts the app
/// again. This only works as long as the returned value exists.
pub fn handle_open(on_open: impl Fn(OpenWindow) + 'static) -> Retained<Delegate> {
    let main_thread = MainThreadMarker::new().expect("runs on the main thread");
    let delegate = Delegate::alloc(main_thread).set_ivars(Box::new(on_open) as OnOpen);
    // SAFETY: `init` of NSObject takes no arguments.
    let delegate: Retained<Delegate> = unsafe { msg_send![super(delegate), init] };
    delegate.register();
    // While launching, macOS installs its own handlers and then sends the file
    // that the app was started with. This is the moment in between.
    // SAFETY: the method takes the notification.
    unsafe {
        NSNotificationCenter::defaultCenter().addObserver_selector_name_object(
            &delegate,
            sel!(launching:),
            Some(NSApplicationWillFinishLaunchingNotification),
            None,
        );
    }
    delegate
}
