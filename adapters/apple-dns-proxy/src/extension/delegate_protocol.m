#import <SystemExtensions/SystemExtensions.h>

// Emit the SDK protocol reference even when the framework publishes no
// runtime protocol entry of its own.
Protocol *gnunet_system_extension_request_delegate_protocol(void) {
    return @protocol(OSSystemExtensionRequestDelegate);
}
