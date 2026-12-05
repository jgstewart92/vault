#import "Core.h"
#include "session.h"
#include "vault.h"
#include "crypto.h"
#include <string.h>

static NSString *const GROUP = @"group.org.jste.vault";   /* the App Group the app and its AutoFill extension share */
static char version_text[32];   /* session.c keeps the pointer */

@implementation Core

+ (dispatch_queue_t)queue
{
    static dispatch_queue_t q;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ q = dispatch_queue_create("org.jste.vault.core", DISPATCH_QUEUE_SERIAL); });
    return q;
}

+ (NSURL *)fileURL
{
    NSURL *group = [NSFileManager.defaultManager containerURLForSecurityApplicationGroupIdentifier:GROUP];
    NSURL *folder = [(group ?: [NSFileManager.defaultManager URLsForDirectory:NSApplicationSupportDirectory inDomains:NSUserDomainMask].firstObject)
                     URLByAppendingPathComponent:@"vault" isDirectory:YES];
    [NSFileManager.defaultManager createDirectoryAtURL:folder withIntermediateDirectories:YES
                                            attributes:@{NSFilePosixPermissions: @0700} error:nil];
    return [folder URLByAppendingPathComponent:@"passwords.vault"];
}

+ (BOOL)exists
{
    return vault_present([self fileURL].fileSystemRepresentation);
}

+ (void)startOnce
{
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *version = [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"?";
        strncpy(version_text, version.UTF8String, sizeof version_text - 1);
        session_start([self fileURL].fileSystemRepresentation, version_text);
    });
}

+ (NSDictionary *)failure:(NSString *)why { return @{@"ok": @NO, @"error": why}; }

+ (NSDictionary *)call:(NSString *)cmd args:(NSDictionary *)args
{
    [self startOnce];
    NSMutableDictionary *request = [NSMutableDictionary dictionaryWithDictionary:args ?: @{}];
    request[@"cmd"] = cmd;
    NSError *error = nil;
    NSData *json = [NSJSONSerialization dataWithJSONObject:request options:0 error:&error];
    if (!json) return [self failure:error.localizedDescription ?: @"unreadable request"];
    NSMutableData *in = [json mutableCopy];
    __block NSDictionary *reply = nil;
    dispatch_sync([self queue], ^{
        Buf out = {0};
        session_request(in.bytes, in.length, true, &out);
        if (out.data) {
            NSData *bytes = [NSData dataWithBytesNoCopy:out.data length:out.size freeWhenDone:NO];
            reply = [NSJSONSerialization JSONObjectWithData:bytes options:0 error:nil];
        }
        buf_free(&out);   // wiped as it goes
    });
    wipe(in.mutableBytes, in.length);
    return [reply isKindOfClass:[NSDictionary class]] ? reply : [self failure:@"unreadable reply"];
}

+ (void)call:(NSString *)cmd args:(NSDictionary *)args then:(void (^)(NSDictionary *reply))then
{
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSDictionary *reply = [self call:cmd args:args];
        dispatch_async(dispatch_get_main_queue(), ^{ then(reply); });
    });
}

+ (void)importData:(NSData *)data password:(NSString *)password then:(void (^)(BOOL ok, BOOL ask, NSString *report))then
{
    [self startOnce];
    dispatch_async([self queue], ^{
        char report[800] = "";
        NSMutableData *copy = [data mutableCopy], *typed = nil;
        if (password) { typed = [[password dataUsingEncoding:NSUTF8StringEncoding] mutableCopy]; [typed appendBytes:"" length:1]; }
        bool ask = false;
        bool ok = session_import(copy.bytes, copy.length, typed ? typed.bytes : NULL, &ask, report, sizeof report);
        wipe(copy.mutableBytes, copy.length);
        if (typed) wipe(typed.mutableBytes, typed.length);
        NSString *said = [NSString stringWithUTF8String:report] ?: @"";
        dispatch_async(dispatch_get_main_queue(), ^{ then(ok, ask, said); });
    });
}

+ (BOOL)ok:(NSDictionary *)reply { return [reply[@"ok"] boolValue]; }
+ (NSString *)error:(NSDictionary *)reply { return [self string:reply[@"error"]]; }
+ (NSString *)string:(id)value { return [value isKindOfClass:[NSString class]] ? value : @""; }
@end
