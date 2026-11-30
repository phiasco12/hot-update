#import "CompanyHotUpdate.h"
#import <WebKit/WebKit.h>
#import <Security/Security.h>
#import <CommonCrypto/CommonDigest.h>

static NSString * const PublicKey = @"MIIBigKCAYEAwaIhRorF37zV00cNScuw3DC3NUNklT4CIExVg755r5+E2gv1SXkCJVa7wrKcsRNzqGhpsGqCOfHd1GbVp5CGAe6zifD6+c6pqcUpcf1uvF7KnaZ8DPbIYgbUtXacq7nOocBDQXGODhoAcqrX+WfvxHmYl6furCTkCAAmz/9yYJAK3yBUeVnm7cug8K2cppJHBjUmmvgxBdPylb3+ja1My28yd9PO7yRj1RNOil4lrZhBmAjVF157JzsP3upHZt+jFxBXkvWuul93V/bM2AYz0hQaISi9+5g7RgywPmV4J0CEyclNwBviK/TnM1HBdkppw46RvaZE6Ph1/+tWXs10MePWbE67rT4D1z6OjkoVhK8/V93UZKPWtodYAQis+4SKMTq7zCR+LGZt3hV2kpwS6zy5zkGMOr3HRzco7qWQcqu2H9IIka6tWOiUkRI0AnpDNRFEXb/sn+sMptem6/v1YCIQQjCFd6Xo7f97zvopVYEVPs9uIjvX6u6h/s8k2yGXAgMBAAE=";
@interface CompanyHotUpdate ()
@property (nonatomic) BOOL busy;
@end
@implementation CompanyHotUpdate
- (NSDictionary *)identity {
    NSBundle *b = NSBundle.mainBundle;
    return @{@"app":b.bundleIdentifier ?: @"", @"platform":@"ios", @"version":[b objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @""};
}
- (void)getInfo:(CDVInvokedUrlCommand *)command {
    [self.commandDelegate sendPluginResult:[CDVPluginResult resultWithStatus:CDVCommandStatus_OK messageAsDictionary:[self identity]] callbackId:command.callbackId];
}
- (void)finish:(CDVInvokedUrlCommand *)command error:(NSString *)error result:(NSDictionary *)result {
    dispatch_async(dispatch_get_main_queue(), ^{
        self.busy = NO;
        CDVPluginResult *r = error ? [CDVPluginResult resultWithStatus:CDVCommandStatus_ERROR messageAsString:error] : [CDVPluginResult resultWithStatus:CDVCommandStatus_OK messageAsDictionary:result];
        [self.commandDelegate sendPluginResult:r callbackId:command.callbackId];
    });
}
static BOOL IsInteger(id value) {
    if (![value isKindOfClass:NSNumber.class] || CFGetTypeID((__bridge CFTypeRef)value) == CFBooleanGetTypeID()) return NO;
    return !CFNumberIsFloatType((__bridge CFNumberRef)value);
}
static NSDictionary *Parse(NSData *data) {
    if (!data) return nil;
    id result = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    return [result isKindOfClass:NSDictionary.class] ? result : nil;
}
static NSData *Decode(id value) {
    return [value isKindOfClass:NSString.class] ? [[NSData alloc] initWithBase64EncodedString:value options:0] : nil;
}
- (void)apply:(CDVInvokedUrlCommand *)command {
    if (self.busy) {
        [self.commandDelegate sendPluginResult:[CDVPluginResult resultWithStatus:CDVCommandStatus_ERROR messageAsString:@"Update in progress"] callbackId:command.callbackId]; return;
    }
    self.busy = YES;
    id envelope = [command argumentAtIndex:0];
    NSDictionary *identity = [self identity];
    [self.commandDelegate runInBackground:^{
        void (^reject)(NSString *) = ^(NSString *error) { [self finish:command error:error result:nil]; };
        if (![envelope isKindOfClass:NSString.class] || [envelope length] > 1048576) { reject(@"Invalid envelope"); return; }
        NSDictionary *outer = Parse([envelope dataUsingEncoding:NSUTF8StringEncoding]);
        NSData *payload = Decode(outer[@"payload"]), *signature = Decode(outer[@"signature"]), *keyData = Decode(PublicKey);
        if (!payload || !signature || !keyData) { reject(@"Invalid encoding or missing key"); return; }
        NSDictionary *attributes = @{(__bridge id)kSecAttrKeyType:(__bridge id)kSecAttrKeyTypeRSA, (__bridge id)kSecAttrKeyClass:(__bridge id)kSecAttrKeyClassPublic};
        SecKeyRef key = SecKeyCreateWithData((__bridge CFDataRef)keyData, (__bridge CFDictionaryRef)attributes, NULL);
        if (!key) { reject(@"Invalid public key"); return; }
        BOOL valid = SecKeyVerifySignature(key, kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256, (__bridge CFDataRef)payload, (__bridge CFDataRef)signature, NULL);
        CFRelease(key);
        if (!valid) { reject(@"Invalid signature"); return; }
        NSDictionary *p = Parse(payload);
        for (NSString *k in @[@"app", @"platform", @"version"]) {
            if (![identity[k] isEqual:p[k]]) { reject(@"Wrong update target"); return; }
        }
        if (!IsInteger(p[@"format"]) || [p[@"format"] integerValue] != 1 || !IsInteger(p[@"sequence"]) || !IsInteger(p[@"expires"])) { reject(@"Invalid release format"); return; }
        long long seq = [p[@"sequence"] longLongValue], expires = [p[@"expires"] longLongValue];
        if (seq < 1 || seq > 9007199254740991LL || expires <= NSDate.date.timeIntervalSince1970) { reject(@"Invalid or expired release"); return; }
        NSString *source = p[@"source"];
        if (![source isKindOfClass:NSString.class] || source.length == 0 || [source lengthOfBytesUsingEncoding:NSUTF8StringEncoding] > 262144) { reject(@"Invalid source size"); return; }
        unsigned char hash[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256(payload.bytes, (CC_LONG)payload.length, hash);
        NSString *digest = [[NSData dataWithBytes:hash length:sizeof(hash)] base64EncodedStringWithOptions:0];
        NSUserDefaults *state = NSUserDefaults.standardUserDefaults;
        NSString *stateKey = [@"company_hot_update:" stringByAppendingString:identity[@"version"]];
        NSDictionary *previous = [state dictionaryForKey:stateKey];
        long long highest = [previous[@"sequence"] longLongValue];
        if (seq < highest || (seq == highest && ![digest isEqual:previous[@"digest"]])) { reject(@"Replay rejected"); return; }
        [state setObject:@{@"sequence":@(seq),@"digest":digest} forKey:stateKey];
        NSString *script = [NSString stringWithFormat:@"(function(){try{(function(){\n%@\n}).call(window);return 'HOT_UPDATE_OK';}catch(e){return 'HOT_UPDATE_ERROR:'+String(e);}})()",source];
        dispatch_async(dispatch_get_main_queue(), ^{
            if (![self.webView isKindOfClass:WKWebView.class]) { reject(@"Unsupported WebView"); return; }
            [(WKWebView *)self.webView evaluateJavaScript:script completionHandler:^(id result, NSError *error) {
                if (error || ![result isEqual:@"HOT_UPDATE_OK"]) { reject(@"Hotfix execution failed"); return; }
                [self finish:command error:nil result:@{@"status":@"applied",@"sequence":@(seq)}];
            }];
        });
    }];
}
@end
