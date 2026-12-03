#import "SurfaceApplePlugin.h"
#import <Security/Security.h>

SURFACE_APPLE_PLUGIN(secure_storage, ^(NSString *op, NSDictionary *args, SurfaceCompletion done) {
    NSString *key = args[@"key"];
    if (![key isKindOfClass:NSString.class] || key.length == 0 || key.length > 256) {
        done(nil, @"Invalid secure storage key"); return;
    }
    NSDictionary *query = @{(__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
                           (__bridge id)kSecAttrService: @"SurfacePHP.secure_storage",
                           (__bridge id)kSecAttrAccount: key};
    OSStatus status;
    if ([op isEqualToString:@"set"]) {
        NSString *value = args[@"value"];
        if (![value isKindOfClass:NSString.class] || value.length > 65536) {
            done(nil, @"Invalid secure storage value"); return;
        }
        NSData *data = [value dataUsingEncoding:NSUTF8StringEncoding];
        if (!data) { done(nil, @"Invalid secure storage text"); return; }
        NSDictionary *attributes = @{(__bridge id)kSecValueData: data};
        status = SecItemUpdate((__bridge CFDictionaryRef)query, (__bridge CFDictionaryRef)attributes);
        if (status == errSecItemNotFound) {
            NSMutableDictionary *item = [query mutableCopy];
            [item addEntriesFromDictionary:attributes];
            item[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
            status = SecItemAdd((__bridge CFDictionaryRef)item, NULL);
        }
    } else if ([op isEqualToString:@"get"]) {
        NSMutableDictionary *request = [query mutableCopy];
        request[(__bridge id)kSecReturnData] = @YES;
        CFTypeRef result = NULL;
        status = SecItemCopyMatching((__bridge CFDictionaryRef)request, &result);
        if (status == errSecItemNotFound) { done(nil, nil); return; }
        if (status == errSecSuccess) {
            NSData *data = CFBridgingRelease(result);
            NSString *value = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
            done(value, value ? nil : @"Invalid stored text"); return;
        }
    } else if ([op isEqualToString:@"delete"]) {
        status = SecItemDelete((__bridge CFDictionaryRef)query);
        if (status == errSecItemNotFound) { done(@YES, nil); return; }
    } else {
        done(nil, @"Unknown secure storage operation"); return;
    }
    done(status == errSecSuccess ? @YES : nil,
         status == errSecSuccess ? nil : [NSString stringWithFormat:@"Keychain error %d", (int)status]);
})
