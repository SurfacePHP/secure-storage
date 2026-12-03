#import <Security/Security.h>
#define PLUGIN_ID "secure_storage"
#include "abi.h"

static NSDictionary *dispatch(NSString *operation, NSDictionary *payload) {
    NSString *key = text(payload, @"key");
    NSString *bundle = NSProcessInfo.processInfo.environment[@"SURFACE_APP_ID"] ?: NSBundle.mainBundle.bundleIdentifier;
    if (!key.length || key.length > 256) return failure(@"Invalid secure storage key.");
    if (!bundle.length) return failure(@"Secure storage requires an application bundle identifier.");
    NSDictionary *query = @{(__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: [bundle stringByAppendingString:@".surface.secure-storage"],
        (__bridge id)kSecAttrAccount: key,
        (__bridge id)kSecUseAuthenticationUI: (__bridge id)kSecUseAuthenticationUIFail};
    OSStatus status;
    if ([operation isEqualToString:@"set"]) {
        NSString *value = text(payload, @"value");
        if (!value || value.length > 65536) return failure(@"Invalid secure storage value.");
        NSDictionary *attributes = @{(__bridge id)kSecValueData: [value dataUsingEncoding:NSUTF8StringEncoding]};
        status = SecItemUpdate((__bridge CFDictionaryRef)query, (__bridge CFDictionaryRef)attributes);
        if (status == errSecItemNotFound) {
            NSMutableDictionary *item = [query mutableCopy];
            [item addEntriesFromDictionary:attributes];
            status = SecItemAdd((__bridge CFDictionaryRef)item, NULL);
            if (status == errSecDuplicateItem)
                status = SecItemUpdate((__bridge CFDictionaryRef)query, (__bridge CFDictionaryRef)attributes);
        }
    } else if ([operation isEqualToString:@"get"]) {
        NSMutableDictionary *search = [query mutableCopy];
        search[(__bridge id)kSecReturnData] = @YES;
        search[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
        CFTypeRef result = NULL;
        status = SecItemCopyMatching((__bridge CFDictionaryRef)search, &result);
        if (status == errSecItemNotFound) return success(nil);
        if (status == errSecSuccess) {
            NSData *data = CFBridgingRelease(result);
            NSString *value = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
            return value ? success(value) : failure(@"Secure storage value cannot be decoded.");
        }
    } else if ([operation isEqualToString:@"delete"]) {
        status = SecItemDelete((__bridge CFDictionaryRef)query);
        if (status == errSecItemNotFound) return success(@YES);
    } else {
        return failure(@"Unknown secure storage operation.");
    }
    return status == errSecSuccess ? success(@YES) : failure(@"Secure storage unavailable or access denied.");
}
