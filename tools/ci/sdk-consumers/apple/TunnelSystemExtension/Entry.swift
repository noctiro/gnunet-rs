import Dispatch
import Foundation
import NetworkExtension

@main
enum TunnelSystemExtension {
    @MainActor
    static func main() {
        autoreleasepool {
            NEProvider.startSystemExtensionMode()
        }
        dispatchMain()
    }
}
