#if canImport(UIKit)
import UIKit

/// Runs one node while the UIKit app is in the foreground, independent of its windows.
@available(iOSApplicationExtension, unavailable)
@available(macCatalystApplicationExtension, unavailable)
@available(tvOSApplicationExtension, unavailable)
@available(visionOSApplicationExtension, unavailable)
@MainActor
public final class GNUnetApplicationLifecycle: NSObject {
    public let node: GNUnetNode
    private let application: UIApplication
    private let onStartError: @MainActor @Sendable (GNUnetNodeError) -> Void
    private var foregroundRun: ForegroundRun?
    private var retirementTask: RetirementTask?

    /// Reports failures before the node reaches readiness on the main actor.
    public init(
        node: GNUnetNode,
        application: UIApplication,
        onStartError: @escaping @MainActor @Sendable (GNUnetNodeError) -> Void
    ) {
        self.node = node
        self.application = application
        self.onStartError = onStartError
        super.init()

        let notifications = NotificationCenter.default
        notifications.addObserver(self, selector: #selector(enterForeground(_:)),
                                  name: UIApplication.willEnterForegroundNotification, object: application)
        // Attaching during launch can precede activation without a foreground notification.
        notifications.addObserver(self, selector: #selector(enterForeground(_:)),
                                  name: UIApplication.didBecomeActiveNotification, object: application)
        notifications.addObserver(self, selector: #selector(enterBackground(_:)),
                                  name: UIApplication.didEnterBackgroundNotification, object: application)
        // The app and last scene can finish the transition in either order.
        notifications.addObserver(self, selector: #selector(enterBackground(_:)),
                                  name: UIScene.didEnterBackgroundNotification, object: nil)

        if application.applicationState == .active || hasForegroundScene {
            startForegroundRun()
        }
    }

    deinit {
        NotificationCenter.default.removeObserver(self)
        node.enqueueStop {}
    }

    @objc private func enterForeground(_: Notification) {
        startForegroundRun()
    }

    private func startForegroundRun() {
        guard foregroundRun == nil else { return }
        retirementTask?.end()
        retirementTask = nil
        let run = ForegroundRun()
        foregroundRun = run
        node.enqueueStartReportingFailure { [weak self] error in
            Task { @MainActor in
                guard let self, self.foregroundRun === run else { return }
                self.onStartError(error)
            }
        }
    }

    @objc private func enterBackground(_: Notification) {
        guard foregroundRun != nil, application.applicationState == .background, !hasForegroundScene else { return }
        foregroundRun = nil
        let task = RetirementTask(application: application)
        retirementTask = task
        task.begin()
        node.enqueueStop { [weak self] in
            Task { @MainActor in
                task.end()
                if self?.retirementTask === task { self?.retirementTask = nil }
            }
        }
    }

    private var hasForegroundScene: Bool {
        application.connectedScenes.contains {
            $0.activationState == .foregroundActive || $0.activationState == .foregroundInactive
        }
    }

    private final class ForegroundRun: Sendable {}

    @MainActor
    private final class RetirementTask {
        private let application: UIApplication
        private var identifier: UIBackgroundTaskIdentifier = .invalid

        init(application: UIApplication) {
            self.application = application
        }

        func begin() {
            identifier = application.beginBackgroundTask(withName: "GNUnet shutdown") { [weak self] in
                self?.end()
            }
        }

        func end() {
            guard identifier != .invalid else { return }
            let original = identifier
            identifier = .invalid
            application.endBackgroundTask(original)
        }
    }
}
#endif
