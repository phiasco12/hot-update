#import "CompanyHotUpdate.h"
#import <Security/Security.h>
#import <CommonCrypto/CommonDigest.h>
#import <QuartzCore/QuartzCore.h>
#import <math.h>
#import <string.h>

// Filled by upgrade.py using the EXACT existing Android platform public key.
static NSString *const HURoot = @"MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAuWiGjooIe163OAxRupO1XJueH4R8BQV6a8+fge3YxSPQRCdHZlAIdA6ksd7M5KJvdcS2NxVaegYebZH8uskeFJ2pTHoSJl0csRjQhXns2+tTK/6MeAdlWIOR+1FZyQEw7EnWqmXkwG2gpYRFTcaBnDrpvIKHmhe7l2Ta+DIH2SA4zR9cUNrvlDBCc7QMoS03un8UWAzUwGh6IsEj/vAehINF9OlKIjvkn61vwQ9O1GReAAB/eHQNQXJVTEnS/+Bigo2oQsLnVuJQcXmZj10sX4gCxMTEsfzsVWkdkpvgQxrmYVQyW7Y/EaxPRbKx8EMoQKiWNA/Ybxf+VJ5DXJV7VgMm8ct3Gd7umxOOOl2JPbHXtEgSrp797R05l3Oflubil6Ism4g8S2F4AuK08NOhxSrgr2FSAmXTO7whPcF+WubcSZ9UYRKjLETae7yOhRf61SUr4aShpb0j+8eBIp5KzKWK0J2lFz9FORm6ThazNI3j64N7ngbGoJe1XjK3r6QZ5gPGLvkjD6rpo0AmxV9VkFmJO6YD6lMZWzNDFi1426OjY6jLlpFCbd78om+L0Qa/lWtFpiZmpEVmBv8U35lvlSGM2ctjh+rTFWEWDNs+DYLauY9Ps1/7PBTOhbBh7fNEfmc3jx7cCEaTwXcIiGdd1WQjueqCODZcjSYNrTa6gC0CAwEAAQ==";
static const NSUInteger HUEnvelopeMax = 1024*1024;
static const NSUInteger HUBlobMax = 64*1024*1024;
static const NSUInteger HUReleaseMax = 256*1024*1024;
static const NSUInteger HUCacheMax = 512*1024*1024;
static const long long HUMaxSequence = 9007199254740991LL;

static void HURequire(BOOL ok, NSString *why) {
    if (!ok) @throw [NSException exceptionWithName:@"HotUpdate" reason:why userInfo:nil];
}
static BOOL HUMatches(id text, NSString *pattern) {
    if (![text isKindOfClass:NSString.class]) return NO;
    NSRange r = [text rangeOfString:pattern options:NSRegularExpressionSearch];
    return r.location == 0 && r.length == [text length];
}
static long long HUInt(id x) {
    HURequire([x isKindOfClass:NSNumber.class] && CFGetTypeID((__bridge CFTypeRef)x) != CFBooleanGetTypeID() && !CFNumberIsFloatType((__bridge CFNumberRef)x), @"Invalid manifest integer");
    long long n = [x longLongValue];
    HURequire(n >= 0 && n <= HUMaxSequence, @"Integer out of range"); return n;
}
static long long HUNow(void) { return (long long)NSDate.date.timeIntervalSince1970; }
static NSData *HUDecode(id x, NSUInteger max) {
    HURequire([x isKindOfClass:NSString.class] && [x length] <= max, @"Invalid base64 field");
    NSData *d = [[NSData alloc] initWithBase64EncodedString:x options:0];
    HURequire(d.length > 0 && [[d base64EncodedStringWithOptions:0] isEqual:x], @"Invalid base64 encoding"); return d;
}
static NSDictionary *HUJSON(NSData *raw) {
    HURequire(raw != nil, @"Missing JSON");
    id obj = [NSJSONSerialization JSONObjectWithData:raw options:0 error:NULL];
    HURequire([obj isKindOfClass:NSDictionary.class], @"Invalid JSON object"); return obj;
}
static NSString *HUHash(NSData *data) {
    unsigned char d[CC_SHA256_DIGEST_LENGTH]; CC_SHA256(data.bytes, (CC_LONG)data.length, d);
    NSMutableString *out = [NSMutableString stringWithCapacity:64];
    for (NSUInteger i=0;i<sizeof d;i++) [out appendFormat:@"%02x",d[i]]; return out;
}
// DER SubjectPublicKeyInfo -> PKCS#1 RSAPublicKey. Security.framework expects
// the latter. Strictly check the RSA algorithm identifier and all boundaries.
static BOOL HUTLV(const uint8_t *p, NSUInteger end, NSUInteger *offset, uint8_t tag, NSRange *r) {
    NSUInteger pos=*offset;
    if (pos >= end || p[pos++] != tag || pos >= end) return NO;
    NSUInteger len=p[pos++];
    if (len & 128) {
        NSUInteger count=len & 127; len=0;
        if (!count || count>4 || count>end-pos || p[pos]==0) return NO;
        for (NSUInteger i=0;i<count;i++) len=(len<<8)|p[pos++];
        if (len<128) return NO;
    }
    if (len>end-pos) return NO;
    *r=NSMakeRange(pos,len); *offset=pos+len; return YES;
}
static NSData *HURSAData(NSData *spki) {
    const uint8_t *p=spki.bytes; NSUInteger o=0; NSRange seq, alg, bits, oid;
    HURequire(HUTLV(p,spki.length,&o,0x30,&seq) && o==spki.length, @"Invalid RSA SPKI");
    NSUInteger end=NSMaxRange(seq); o=seq.location;
    HURequire(HUTLV(p,end,&o,0x30,&alg) && HUTLV(p,end,&o,0x03,&bits) && o==end && bits.length>1 && p[bits.location]==0, @"Invalid RSA SPKI fields");
    NSUInteger a=alg.location, ae=NSMaxRange(alg);
    static const uint8_t rsaOID[]={0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01};
    HURequire(HUTLV(p,ae,&a,0x06,&oid) && oid.length==sizeof rsaOID && !memcmp(p+oid.location,rsaOID,sizeof rsaOID), @"Not an RSA public key");
    if(a<ae){NSRange null; HURequire(HUTLV(p,ae,&a,0x05,&null) && null.length==0 && a==ae,@"Invalid RSA algorithm parameters");}
    NSData *key=[spki subdataWithRange:NSMakeRange(bits.location+1,bits.length-1)];
    const uint8_t *k=key.bytes; NSUInteger q=0; NSRange ks, modulus, exponent;
    HURequire(HUTLV(k,key.length,&q,0x30,&ks) && q==key.length,@"Invalid RSA public key");
    q=ks.location; HURequire(HUTLV(k,NSMaxRange(ks),&q,0x02,&modulus) && HUTLV(k,NSMaxRange(ks),&q,0x02,&exponent) && q==NSMaxRange(ks) && modulus.length>0 && exponent.length>0,@"Invalid RSA integers");
    return key;
}
static void HUVerify(NSData *body, NSData *signature, NSString *encoded) {
    NSData *keyData=HURSAData(HUDecode(encoded,8192));
    NSDictionary *attrs=@{(__bridge id)kSecAttrKeyType:(__bridge id)kSecAttrKeyTypeRSA,(__bridge id)kSecAttrKeyClass:(__bridge id)kSecAttrKeyClassPublic};
    SecKeyRef key=SecKeyCreateWithData((__bridge CFDataRef)keyData,(__bridge CFDictionaryRef)attrs,NULL);
    HURequire(key != NULL,@"Cannot import platform public key");
    NSDictionary *ka=CFBridgingRelease(SecKeyCopyAttributes(key));
    NSUInteger bits=[ka[(__bridge id)kSecAttrKeySizeInBits] unsignedIntegerValue];
    BOOL valid=bits>=3072 && bits<=8192 && SecKeyVerifySignature(key,kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256,(__bridge CFDataRef)body,(__bridge CFDataRef)signature,NULL);
    CFRelease(key); HURequire(valid,@"Invalid RSA signature or key size");
}
static NSDictionary *HUCertificate(id x, NSString *key) {
    HURequire([x isKindOfClass:NSDictionary.class],@"Missing platform certificate");
    NSData *raw=HUDecode(x[@"payload"],16384); HUVerify(raw,HUDecode(x[@"signature"],2048),key); return HUJSON(raw);
}
static NSString *HUMime(NSString *path) {
    return @{@"js":@"application/javascript",@"css":@"text/css",@"html":@"text/html",@"htm":@"text/html",@"json":@"application/json",@"png":@"image/png",@"jpg":@"image/jpeg",@"jpeg":@"image/jpeg",@"gif":@"image/gif",@"webp":@"image/webp",@"ico":@"image/x-icon"}[path.pathExtension.lowercaseString];
}
static BOOL HUPath(id p) {
    if (!HUMatches(p,@"^[A-Za-z0-9_-][A-Za-z0-9_./-]*$") || [p length]>240 || !HUMime(p)) return NO;
    NSString *lower=[p lowercaseString];
    if ([lower isEqual:@"cordova.js"] || [lower isEqual:@"cordova_plugins.js"] || [lower hasPrefix:@"plugins/"] || [lower hasPrefix:@"__hotupdate__/"]) return NO;
    for (NSString *part in [p componentsSeparatedByString:@"/"]) if (!part.length || [part isEqual:@"."] || [part isEqual:@".."]) return NO;
    return YES;
}
static NSData *HUFile(NSURL *url, NSUInteger limit) {
    NSNumber *regular=nil,*size=nil,*symlink=nil;
    if (![url getResourceValue:&regular forKey:NSURLIsRegularFileKey error:NULL] || !regular.boolValue || ![url getResourceValue:&size forKey:NSURLFileSizeKey error:NULL] || size.unsignedLongLongValue>limit || ![url getResourceValue:&symlink forKey:NSURLIsSymbolicLinkKey error:NULL] || symlink.boolValue) return nil;
    NSData *data=[NSData dataWithContentsOfURL:url options:NSDataReadingMappedIfSafe error:NULL];
    return data.length==size.unsignedLongLongValue ? data : nil;
}
static void HUMain(dispatch_block_t block) { if (NSThread.isMainThread) block(); else dispatch_sync(dispatch_get_main_queue(),block); }

// HTTPS-only bounded response collector. Redirects and authentication overrides
// are never accepted. Each request has both a time and a byte limit.
@interface HUHTTP : NSObject <NSURLSessionDataDelegate, NSURLSessionTaskDelegate>
@property(nonatomic) NSUInteger limit;
@property(nonatomic) NSInteger status;
@property(nonatomic,strong) NSMutableData *bytes;
@property(nonatomic,strong) NSError *error;
@property(nonatomic,strong) dispatch_semaphore_t done;
@property(nonatomic,copy) void (^progress)(NSUInteger);
@end
@implementation HUHTTP
- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task willPerformHTTPRedirection:(NSHTTPURLResponse *)response newRequest:(NSURLRequest *)request completionHandler:(void (^)(NSURLRequest *))completionHandler { completionHandler(nil); }
- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)task didReceiveResponse:(NSURLResponse *)response completionHandler:(void (^)(NSURLSessionResponseDisposition))completionHandler {
    self.status=[(NSHTTPURLResponse *)response statusCode]; long long n=response.expectedContentLength;
    completionHandler((self.status==200 || self.status==204) && (n<0 || (unsigned long long)n<=self.limit) ? NSURLSessionResponseAllow : NSURLSessionResponseCancel);
}
- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)task didReceiveData:(NSData *)data {
    if (data.length>self.limit-self.bytes.length) { [task cancel]; return; }
    [self.bytes appendData:data]; if(self.progress)self.progress(self.bytes.length);
}
- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error { self.error=error; dispatch_semaphore_signal(self.done); }
@end
// The identifier is random and stable across native versions; never use IDFA or a hardware ID.
static NSString *HUInstallationId(void) {
    static NSString *cached = nil;
    @synchronized ([NSUUID class]) {
        if (cached) return cached;
        @try {
            NSFileManager *fm = [NSFileManager defaultManager];
            NSURL *support = [[fm URLsForDirectory:NSApplicationSupportDirectory inDomains:NSUserDomainMask] firstObject];
            if (!support) return nil;
            NSURL *folder = [support URLByAppendingPathComponent:@"hotupdate-metering" isDirectory:YES];
            if (![fm createDirectoryAtURL:folder withIntermediateDirectories:YES attributes:nil error:NULL]) return nil;
            if (![folder setResourceValue:@YES forKey:NSURLIsExcludedFromBackupKey error:NULL]) return nil;
            NSURL *file = [folder URLByAppendingPathComponent:@"installation-v1" isDirectory:NO];
            if ([fm fileExistsAtPath:file.path]) {
                NSString *stored = [NSString stringWithContentsOfURL:file encoding:NSUTF8StringEncoding error:NULL];
                if (!stored) return nil;
                NSUUID *parsed = [[NSUUID alloc] initWithUUIDString:stored];
                if (parsed) { cached = [[[parsed UUIDString] lowercaseString] copy]; return cached; }
            }
            NSString *identifier = [[[NSUUID UUID] UUIDString] lowercaseString];
            if (![identifier writeToURL:file atomically:YES encoding:NSUTF8StringEncoding error:NULL]) return nil;
            cached = [identifier copy]; return cached;
        } @catch (NSException *ignored) { return nil; }
    }
}
static NSData *HURequest(NSURL *url,NSUInteger limit,BOOL allowEmpty,void (^progress)(NSUInteger)) {
    HUHTTP *d=[HUHTTP new]; d.limit=limit; d.bytes=[NSMutableData data]; d.done=dispatch_semaphore_create(0); d.progress=progress;
    NSURLSessionConfiguration *cfg=NSURLSessionConfiguration.ephemeralSessionConfiguration;
    cfg.timeoutIntervalForRequest=15; cfg.timeoutIntervalForResource=120; cfg.URLCache=nil; cfg.HTTPCookieStorage=nil; cfg.URLCredentialStorage=nil; cfg.HTTPShouldSetCookies=NO;
    NSURLSession *session=[NSURLSession sessionWithConfiguration:cfg delegate:d delegateQueue:nil];
    NSMutableURLRequest *r=[NSMutableURLRequest requestWithURL:url cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:15];
    if (allowEmpty) { NSString *installation=HUInstallationId(); if(installation) [r setValue:installation forHTTPHeaderField:@"X-HotUpdate-Installation"]; }
    [r setValue:@"identity" forHTTPHeaderField:@"Accept-Encoding"]; [r setValue:@"HotUpdate-iOS/1.1.0" forHTTPHeaderField:@"User-Agent"];
    NSURLSessionDataTask *task=[session dataTaskWithRequest:r]; [task resume];
    BOOL timeout=dispatch_semaphore_wait(d.done,dispatch_time(DISPATCH_TIME_NOW,125*NSEC_PER_SEC))!=0;
    if(timeout){[session invalidateAndCancel];HURequire(NO,@"Download timeout");}
    [session finishTasksAndInvalidate];
    HURequire(!d.error && (d.status==200 || (allowEmpty && d.status==204)),[NSString stringWithFormat:@"Update server HTTP %ld (%@)",(long)d.status,d.error.localizedDescription ?: @"unexpected response"]);
    if (d.status==204) return nil;
    return d.bytes;
}

#import "HUAdvanced.h"

// A native card with an animated progress ring. The same view controller is
// retained from confirmation to completion, so no alert presentation race.
@interface HUUpdatePanel : UIViewController
@property(nonatomic,strong) UILabel *heading;
@property(nonatomic,strong) UILabel *detail;
@property(nonatomic,strong) UILabel *percentLabel;
@property(nonatomic,strong) UIButton *primary;
@property(nonatomic,strong) UIButton *secondary;
@property(nonatomic,strong) CAShapeLayer *ring;
@property(nonatomic,strong) CAShapeLayer *check;
@property(nonatomic,copy) void (^decision)(BOOL);
@property(nonatomic) BOOL finished;
- (void)configureTitle:(NSString *)title detail:(NSString *)detail;
- (void)downloading;
- (void)update:(NSUInteger)percent phase:(NSString *)phase;
- (void)complete:(BOOL)success;
@end
@implementation HUUpdatePanel
- (UIColor *)accent { return [UIColor colorWithRed:.369 green:.918 blue:.831 alpha:1]; }
- (UILabel *)label:(CGFloat)size weight:(UIFontWeight)weight color:(UIColor *)color {
    UILabel *l=[UILabel new];l.font=[UIFont systemFontOfSize:size weight:weight];l.textColor=color;l.textAlignment=NSTextAlignmentCenter;l.numberOfLines=0;return l;
}
- (UIButton *)button:(NSString *)title primary:(BOOL)primary {
    UIButton *b=[UIButton buttonWithType:UIButtonTypeSystem];[b setTitle:title forState:UIControlStateNormal];[b setTitleColor:primary?[UIColor colorWithRed:.025 green:.18 blue:.165 alpha:1]:UIColor.whiteColor forState:UIControlStateNormal];
    b.backgroundColor=primary?[self accent]:[UIColor colorWithRed:.204 green:.259 blue:.333 alpha:1];b.layer.cornerRadius=13;b.titleLabel.font=[UIFont systemFontOfSize:16 weight:UIFontWeightSemibold];[b.heightAnchor constraintGreaterThanOrEqualToConstant:48].active=YES;return b;
}
- (void)viewDidLoad {
    [super viewDidLoad];self.view.backgroundColor=[UIColor colorWithWhite:0 alpha:.72];
    UIView *card=[UIView new];card.translatesAutoresizingMaskIntoConstraints=NO;card.backgroundColor=[UIColor colorWithRed:.067 green:.094 blue:.153 alpha:1];card.layer.cornerRadius=26;
    [self.view addSubview:card];UILayoutGuide *safe=self.view.safeAreaLayoutGuide;
    NSLayoutConstraint *preferred=[card.widthAnchor constraintEqualToConstant:360];preferred.priority=750;
    [NSLayoutConstraint activateConstraints:@[preferred,[card.centerXAnchor constraintEqualToAnchor:safe.centerXAnchor],[card.centerYAnchor constraintEqualToAnchor:safe.centerYAnchor],[card.leadingAnchor constraintGreaterThanOrEqualToAnchor:safe.leadingAnchor constant:16],[card.trailingAnchor constraintLessThanOrEqualToAnchor:safe.trailingAnchor constant:-16],[card.topAnchor constraintGreaterThanOrEqualToAnchor:safe.topAnchor constant:12],[card.bottomAnchor constraintLessThanOrEqualToAnchor:safe.bottomAnchor constant:-12]]];
    UILabel *eyebrow=[self label:12 weight:UIFontWeightBold color:[self accent]];eyebrow.text=@"APP UPDATE";
    UIView *ringBox=[UIView new];[ringBox.widthAnchor constraintEqualToConstant:126].active=YES;[ringBox.heightAnchor constraintEqualToConstant:126].active=YES;
    CAShapeLayer *track=[CAShapeLayer layer];track.path=[UIBezierPath bezierPathWithArcCenter:CGPointMake(63,63) radius:54 startAngle:-M_PI_2 endAngle:3*M_PI_2 clockwise:YES].CGPath;track.strokeColor=[UIColor colorWithRed:.204 green:.259 blue:.333 alpha:1].CGColor;track.fillColor=[UIColor colorWithRed:.11 green:.17 blue:.23 alpha:1].CGColor;track.lineWidth=6;[ringBox.layer addSublayer:track];
    self.ring=[CAShapeLayer layer];self.ring.path=track.path;self.ring.strokeColor=[self accent].CGColor;self.ring.fillColor=UIColor.clearColor.CGColor;self.ring.lineWidth=6;self.ring.lineCap=kCALineCapRound;self.ring.strokeEnd=.83;[ringBox.layer addSublayer:self.ring];
    self.percentLabel=[self label:28 weight:UIFontWeightBold color:UIColor.whiteColor];self.percentLabel.translatesAutoresizingMaskIntoConstraints=NO;self.percentLabel.text=@"↓";[ringBox addSubview:self.percentLabel];[NSLayoutConstraint activateConstraints:@[[self.percentLabel.centerXAnchor constraintEqualToAnchor:ringBox.centerXAnchor],[self.percentLabel.centerYAnchor constraintEqualToAnchor:ringBox.centerYAnchor]]];
    self.heading=[self label:23 weight:UIFontWeightBold color:UIColor.whiteColor];self.detail=[self label:14 weight:UIFontWeightRegular color:[UIColor colorWithRed:.725 green:.773 blue:.839 alpha:1]];
    self.primary=[self button:@"Update now" primary:YES];self.secondary=[self button:@"Later" primary:NO];[self.primary addTarget:self action:@selector(primaryTap) forControlEvents:UIControlEventTouchUpInside];[self.secondary addTarget:self action:@selector(secondaryTap) forControlEvents:UIControlEventTouchUpInside];
    UIStackView *buttons=[[UIStackView alloc] initWithArrangedSubviews:@[self.primary,self.secondary]];buttons.axis=UILayoutConstraintAxisVertical;buttons.spacing=8;
    UIStackView *stack=[[UIStackView alloc] initWithArrangedSubviews:@[eyebrow,ringBox,self.heading,self.detail,buttons]];stack.axis=UILayoutConstraintAxisVertical;stack.alignment=UIStackViewAlignmentCenter;stack.spacing=14;stack.translatesAutoresizingMaskIntoConstraints=NO;[card addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[[stack.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:24],[stack.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-24],[stack.topAnchor constraintEqualToAnchor:card.topAnchor constant:22],[stack.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-24],[buttons.widthAnchor constraintEqualToAnchor:stack.widthAnchor],[self.heading.widthAnchor constraintEqualToAnchor:stack.widthAnchor],[self.detail.widthAnchor constraintEqualToAnchor:stack.widthAnchor]]];
    self.view.accessibilityViewIsModal=YES;
}
- (void)configureTitle:(NSString *)title detail:(NSString *)detail { [self loadViewIfNeeded];self.heading.text=title;self.detail.text=detail; }
- (void)primaryTap { if(self.finished){[self dismissViewControllerAnimated:YES completion:nil];return;}void (^callback)(BOOL)=self.decision;self.decision=nil;if(callback){[self downloading];callback(YES);} }
- (void)secondaryTap { void (^callback)(BOOL)=self.decision;self.decision=nil;[self dismissViewControllerAnimated:YES completion:nil];if(callback)callback(NO); }
- (void)downloading { self.primary.hidden=YES;self.secondary.hidden=YES;self.heading.text=@"Installing update";self.detail.text=@"Preparing verified files…";self.percentLabel.text=@"0%";self.ring.strokeEnd=0; }
- (void)update:(NSUInteger)percent phase:(NSString *)phase { self.percentLabel.text=[NSString stringWithFormat:@"%lu%%",(unsigned long)percent];self.ring.strokeEnd=percent/100.0;self.detail.text=[phase isEqual:@"verifying"]?@"Verifying files…":@"Downloading files…"; }
- (void)complete:(BOOL)success {
    self.finished=YES;self.decision=nil;self.heading.text=success?@"Update ready":@"Update failed";self.detail.text=success?@"Update installed successfully. Completely close the app from the app switcher (swipe it away), then reopen it.":@"The current application has not been changed. Please try again.";
    self.primary.hidden=NO;self.secondary.hidden=YES;[self.primary setTitle:@"OK" forState:UIControlStateNormal];self.ring.strokeEnd=1;
    if(success){self.percentLabel.text=@"";UIBezierPath *p=[UIBezierPath bezierPath];[p moveToPoint:CGPointMake(37,64)];[p addLineToPoint:CGPointMake(55,82)];[p addLineToPoint:CGPointMake(91,44)];self.check=[CAShapeLayer layer];self.check.path=p.CGPath;self.check.strokeColor=[self accent].CGColor;self.check.fillColor=UIColor.clearColor.CGColor;self.check.lineWidth=7;self.check.lineCap=kCALineCapRound;self.check.lineJoin=kCALineJoinRound;[self.ring.superlayer addSublayer:self.check];CABasicAnimation *animation=[CABasicAnimation animationWithKeyPath:@"strokeEnd"];animation.fromValue=@0;animation.toValue=@1;animation.duration=.65;[self.check addAnimation:animation forKey:@"drawCheck"];}
    else{self.percentLabel.text=@"!";self.ring.strokeColor=[UIColor colorWithRed:.99 green:.64 blue:.69 alpha:1].CGColor;}
    UIAccessibilityPostNotification(UIAccessibilityScreenChangedNotification,self.heading);
}
@end

@interface CompanyHotUpdate ()
@property(nonatomic,copy) NSDictionary *identity;
@property(nonatomic,copy) NSDictionary *state;
@property(nonatomic,copy) NSDictionary<NSString *,NSDictionary *> *launch;
@property(nonatomic,copy) NSDictionary *progress;
@property(nonatomic,strong) NSURL *directory;
@property(nonatomic,strong) NSURL *bundleWWW;
@property(nonatomic,copy) NSString *scheme;
@property(nonatomic,copy) NSString *host;
@property(nonatomic,copy) NSString *startPage;
@property(nonatomic,copy) NSString *startupError;
@property(nonatomic,copy) NSString *activationError;
@property(nonatomic,strong) NSNumber *launchSequence;
@property(nonatomic,strong) NSMutableSet<NSString *> *servedPaths;
@property(nonatomic) NSUInteger interceptedRequests;
@property(nonatomic) BOOL busy;
@property(nonatomic) BOOL staged;
@property(nonatomic) BOOL declined;
@property(nonatomic) BOOL checked;
@property(nonatomic) BOOL disposed;
@property(nonatomic,strong) HUUpdatePanel *panel;
@property(nonatomic,strong) NSMapTable *tasks;
@end

@implementation CompanyHotUpdate
- (NSURL *)blob:(NSString *)hash { return [[self.directory URLByAppendingPathComponent:@"blobs" isDirectory:YES] URLByAppendingPathComponent:hash]; }
- (NSDictionary *)verify:(NSData *)envelope digest:(NSString **)digest {
    HURequire(envelope.length>0 && envelope.length<=HUEnvelopeMax,@"Invalid manifest size");
    NSDictionary *outer=HUJSON(envelope);
    NSData *raw=HUDecode(outer[@"payload"],HUEnvelopeMax), *sig=HUDecode(outer[@"signature"],2048);
    NSDictionary *issuer=HUCertificate(outer[@"issuer"],HURoot);
    HURequire([issuer[@"purpose"] isEqual:@"hu-issuer-v1"] && HUInt(issuer[@"expires"])>HUNow(),@"Invalid or expired platform issuer");
    NSDictionary *cert=HUCertificate(outer[@"app_certificate"],issuer[@"public_key"]);
    HURequire([cert[@"purpose"] isEqual:@"hu-app-v1"] && [cert[@"app_key"] isEqual:self.identity[@"appKey"]],@"Application certificate binding mismatch");
    NSDictionary *p=HUJSON(raw);
    HUVerify(raw,sig,cert[@"public_key"]);
    for(NSString *field in @[@"app",@"platform",@"version"])HURequire([self.identity[field] isEqual:cert[field]] && [self.identity[field] isEqual:p[field]],@"Wrong certificate or manifest target");
    HURequire(HUInt(p[@"format"])==4 && HUInt(p[@"sequence"])>0 && HUInt(p[@"expires"])>HUNow(),@"Invalid or expired release");
    HURequire([p[@"files"] isKindOfClass:NSArray.class] && [p[@"files"] count]<=1000,@"Invalid file list");
    NSMutableSet *paths=[NSMutableSet set]; NSMutableDictionary *sizes=[NSMutableDictionary dictionary]; NSUInteger total=0;
    for(id e in p[@"files"]){
        HURequire([e isKindOfClass:NSDictionary.class],@"Invalid file entry");
        NSString *path=e[@"path"],*hash=e[@"sha256"]; long long size=HUInt(e[@"size"]);
        HURequire(HUAdvancedEntry(e,HUPath(path),self.bundleWWW,@"cordova") && ![paths containsObject:path.lowercaseString] && HUMatches(hash,@"^[0-9a-f]{64}$") && size>0 && size<=HUBlobMax && (total+=(NSUInteger)size)<=HUReleaseMax,@"Invalid manifest path, size or hash");
        [paths addObject:path.lowercaseString];
        NSURL *original=[self.bundleWWW URLByAppendingPathComponent:path]; NSNumber *regular=nil;
        HURequire([original getResourceValue:&regular forKey:NSURLIsRegularFileKey error:NULL] && regular.boolValue,@"Replacement path is not in the original application bundle");
        HURequire(!sizes[hash] || [sizes[hash] longLongValue]==size,@"Conflicting blob size"); sizes[hash]=@(size);
    }
    if(digest)*digest=HUHash(raw); return p;
}
- (BOOL)validBlob:(NSDictionary *)e {
    NSData *data=HUFile([self blob:e[@"sha256"]],HUBlobMax);
    return data && data.length==[e[@"size"] unsignedLongLongValue] && [HUHash(data) isEqual:e[@"sha256"]];
}
- (void)pluginInitialize {
    [super pluginInitialize]; self.launch=@{}; self.state=@{}; self.progress=@{@"phase":@"idle",@"percent":@0}; self.tasks=[NSMapTable strongToStrongObjectsMapTable]; self.servedPaths=[NSMutableSet set];
    @try {
        // Settings are read from Cordova's bundled native configuration, not JavaScript.
        CDVSettingsDictionary *settings=self.commandDelegate.settings;
        NSString *binding=[settings cordovaSettingForKey:@"HotUpdateAppKey"];
        HURequire(HUMatches(binding,@"^hu_[0-9a-f]{32}$"),@"HotUpdateAppKey is missing or invalid in native config.xml");
        NSBundle *b=NSBundle.mainBundle;
        self.identity=@{@"app":b.bundleIdentifier ?: @"",@"platform":@"ios",@"version":[b objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"",@"appKey":binding};
        HURequire([self.identity[@"app"] length]>0 && [self.identity[@"version"] length]>0,@"Cannot read native application identity");
        self.scheme=self.viewController.appScheme ?: @"app";
        NSString *hostname=[settings cordovaSettingForKey:@"Hostname"];
        self.host=[hostname isKindOfClass:NSString.class] ? hostname.lowercaseString : @"localhost";
        HURequire([NSStringFromClass([self.webViewEngine class]) isEqual:@"CDVWebViewEngine"],@"Hot Update requires the standard Cordova WKWebView engine");
        HURequire(![WKWebView handlesURLScheme:self.scheme] && self.host.length>0,@"Hot Update requires Cordova's custom app URL scheme (not file/http/https)");
        self.startPage=self.viewController.startPage ?: @"index.html";
        HURequire(HUPath(self.startPage),@"Hot Update requires a local bundled start page");
        self.bundleWWW=[b URLForResource:self.viewController.webContentFolderName ?: @"www" withExtension:nil];
        HURequire(self.bundleWWW!=nil,@"Cannot locate bundled web assets");
        NSString *scope=HUHash([[NSString stringWithFormat:@"%@|%@|%@",self.identity[@"app"],binding,self.identity[@"version"]] dataUsingEncoding:NSUTF8StringEncoding]);
        NSFileManager *fm=NSFileManager.defaultManager;
        NSURL *support=[fm URLsForDirectory:NSApplicationSupportDirectory inDomains:NSUserDomainMask].firstObject;
        NSURL *root=[support URLByAppendingPathComponent:@"CompanyHotUpdate" isDirectory:YES];
        self.directory=[root URLByAppendingPathComponent:scope isDirectory:YES];
        HURequire([fm createDirectoryAtURL:[self.directory URLByAppendingPathComponent:@"blobs" isDirectory:YES] withIntermediateDirectories:YES attributes:nil error:NULL],@"Cannot create private update directory");
        HURequire([root setResourceValue:@YES forKey:NSURLIsExcludedFromBackupKey error:NULL],@"Cannot exclude update cache from backup");
        NSURL *stateURL=[self.directory URLByAppendingPathComponent:@"state.json"];
        if([fm fileExistsAtPath:stateURL.path]){
            self.state=HUJSON(HUFile(stateURL,2*HUEnvelopeMax));
            HURequire(HUInt(self.state[@"sequence"])>0 && HUMatches(self.state[@"digest"],@"^[0-9a-f]{64}$") && [self.state[@"envelope"] isKindOfClass:NSString.class],@"Invalid saved replay state");
            // Expired/corrupt cached releases are not served. Never choose an old release.
            @try {
                NSString *digest=nil; NSDictionary *p=[self verify:HUDecode(self.state[@"envelope"],2*HUEnvelopeMax) digest:&digest];
                HURequire([digest isEqual:self.state[@"digest"]] && HUInt(p[@"sequence"])==HUInt(self.state[@"sequence"]),@"Cached replay state mismatch");
                NSMutableDictionary *snapshot=[NSMutableDictionary dictionary];
                for(NSDictionary *e in p[@"files"]){ @autoreleasepool { HURequire([self validBlob:e],@"Missing or corrupted cached file"); snapshot[e[@"path"]]=e; } }
                self.launch=[snapshot copy]; self.launchSequence=p[@"sequence"];
                NSLog(@"[HotUpdate] Cold-start verified release %@ with %lu files", self.launchSequence,(unsigned long)self.launch.count);
            } @catch(NSException *e){ self.activationError=e.reason ?: @"Cached release rejected"; NSLog(@"[HotUpdate] Cached release rejected: %@",self.activationError); }
        }
        // Optional native recovery when a customer configures a recovery URL.
        NSString *recovery=[settings cordovaSettingForKey:@"HotUpdateRecoveryEndpoint"];
        if([recovery isKindOfClass:NSString.class] && recovery.length){
            __weak typeof(self) weak=self;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW,25*NSEC_PER_SEC),dispatch_get_main_queue(),^{
                CompanyHotUpdate *strong=weak;
                if(strong && !strong.checked && !strong.busy && !strong.disposed && UIApplication.sharedApplication.applicationState==UIApplicationStateActive) [strong begin:recovery command:nil];
            });
        }
    } @catch(NSException *e){ self.startupError=e.reason; NSLog(@"[HotUpdate] Initialization: %@",e.reason); }
}
- (void)send:(CDVInvokedUrlCommand *)command result:(NSDictionary *)result error:(NSString *)error {
    if(!command){if(error)NSLog(@"[HotUpdate] %@",error);return;}
    CDVPluginResult *r=error ? [CDVPluginResult resultWithStatus:CDVCommandStatus_ERROR messageAsString:error] : [CDVPluginResult resultWithStatus:CDVCommandStatus_OK messageAsDictionary:result];
    [self.commandDelegate sendPluginResult:r callbackId:command.callbackId];
}
- (NSDictionary *)activationInfo {
    NSMutableDictionary *info=[@{@"iosRevision":@120,@"storedSequence":self.state[@"sequence"] ?: @0,
        @"activeSequence":self.launchSequence ?: @0,@"activeFiles":@(self.launch.count),
        @"servedUpdatedFiles":@(self.servedPaths.count),@"interceptedRequests":@(self.interceptedRequests),
        @"servedPaths":[self.servedPaths.allObjects sortedArrayUsingSelector:@selector(compare:)],
        @"restartPending":self.staged ? @YES : @NO} mutableCopy];
    if(self.activationError)info[@"activationError"]=self.activationError;
    return info;
}
- (void)getInfo:(CDVInvokedUrlCommand *)command {
    if(self.startupError){[self send:command result:nil error:self.startupError];return;}
    NSMutableDictionary *info=[self.identity mutableCopy];[info addEntriesFromDictionary:[self activationInfo]];
    [self send:command result:info error:nil];
}
- (void)getProgress:(CDVInvokedUrlCommand *)command { [self send:command result:self.progress error:nil]; }
- (void)getBuildInventory:(CDVInvokedUrlCommand *)command {
    @try{HURequire(!self.startupError&&self.bundleWWW!=nil,@"Native build unavailable");[self send:command result:HUAdvancedBuildInventory(self.bundleWWW,@"cordova") error:nil];}
    @catch(NSException *error){[self send:command result:nil error:error.reason ?: @"Cannot read build inventory"];}
}
- (void)getRemotePluginConfig:(CDVInvokedUrlCommand *)command {
    @try{HURequire(!self.startupError&&self.bundleWWW!=nil,@"Native build unavailable");[self send:command result:HUAdvancedRemoteConfig(self.bundleWWW,self.directory,self.launch) error:nil];}
    @catch(NSException *error){[self send:command result:nil error:error.reason ?: @"Cannot read remote configuration"];}
}
- (void)check:(CDVInvokedUrlCommand *)command { [self begin:[command argumentAtIndex:0] command:command]; }
- (void)begin:(id)endpoint command:(CDVInvokedUrlCommand *)command {
    if(self.startupError || self.disposed){[self send:command result:nil error:self.startupError ?: @"Plugin disposed"];return;}
    if(self.busy){[self send:command result:nil error:@"Update in progress"];return;}
    if(self.staged){[self send:command result:@{@"status":@"already-applied",@"restartRequired":@YES,@"activation":[self activationInfo]} error:nil];return;}
    if(![endpoint isKindOfClass:NSString.class]){[self send:command result:nil error:@"HTTPS endpoint required"];return;}
    self.busy=YES; self.checked=YES;
    [self.commandDelegate runInBackground:^{
        NSDictionary *out=nil; NSString *error=nil;
        @try { out=[self install:endpoint]; }
        @catch(NSException *e){error=e.reason ?: @"Update failed";}
        dispatch_async(dispatch_get_main_queue(),^{
            self.busy=NO;
            if(error){self.progress=@{@"phase":@"failed",@"percent":@0};if(self.panel)[self finishUI:NO];}
            NSMutableDictionary *details=[out mutableCopy];
            if(details)details[@"activation"]=[self activationInfo];
            [self send:command result:details error:error];
        });
    }];
}
- (NSURLComponents *)endpoint:(NSString *)text {
    NSURLComponents *u=[NSURLComponents componentsWithString:text];
    HURequire([u.scheme.lowercaseString isEqual:@"https"] && u.host.length && !u.user && !u.password && !u.fragment && u.URL!=nil,@"HTTPS endpoint required");
    NSMutableArray *q=[NSMutableArray array];
    for(NSURLQueryItem *item in u.queryItems ?: @[])if(![@[@"app",@"platform",@"version",@"appKey",@"blob",@"huAdvanced",@"huInstallation"] containsObject:item.name])[q addObject:item];
    for(NSString *field in @[@"app",@"platform",@"version",@"appKey"])[q addObject:[NSURLQueryItem queryItemWithName:field value:self.identity[field]]];
    [q addObject:[NSURLQueryItem queryItemWithName:@"huAdvanced" value:@"1"]];u.queryItems=q; return u;
}
- (void)active {
    __block BOOL ok; HUMain(^{ok=!self.disposed && UIApplication.sharedApplication.applicationState==UIApplicationStateActive;});
    HURequire(ok,@"Update interrupted; reopen the app and try again");
}
- (UIViewController *)presenter {
    UIViewController *vc=self.viewController;
    while(vc.presentedViewController)vc=vc.presentedViewController;
    return vc;
}
- (BOOL)confirm:(NSUInteger)bytes repair:(BOOL)repair {
    dispatch_semaphore_t done=dispatch_semaphore_create(0); __block BOOL accepted=NO, completed=NO;
    void (^resolve)(BOOL)=^(BOOL yes){if(!completed){completed=YES;accepted=yes;dispatch_semaphore_signal(done);}};
    HUMain(^{
        if(self.declined || self.disposed || UIApplication.sharedApplication.applicationState!=UIApplicationStateActive){resolve(NO);return;}
        UIViewController *vc=[self presenter];if(!vc.view.window){resolve(NO);return;}
        HUUpdatePanel *panel=[HUUpdatePanel new];panel.modalPresentationStyle=UIModalPresentationOverFullScreen;panel.modalTransitionStyle=UIModalTransitionStyleCrossDissolve;panel.modalInPresentation=YES;
        NSString *size=[NSByteCountFormatter stringFromByteCount:bytes countStyle:NSByteCountFormatterCountStyleFile];
        [panel configureTitle:repair ? @"Repair update?" : @"Update available" detail:[NSString stringWithFormat:@"%@ to download. You will be asked to close and reopen the app when it is ready.",size]];
        __weak typeof(self) weak=self;panel.decision=^(BOOL yes){if(!yes)weak.panel=nil;resolve(yes);};self.panel=panel;
        [vc presentViewController:panel animated:YES completion:nil];
    });
    if(dispatch_semaphore_wait(done,dispatch_time(DISPATCH_TIME_NOW,120*NSEC_PER_SEC))!=0)HUMain(^{resolve(NO);self.panel.decision=nil;[self.panel dismissViewControllerAnimated:YES completion:nil];self.panel=nil;});
    return accepted;
}
- (void)showProgress { HUMain(^{[self.panel downloading];}); }
- (void)updateProgress:(NSString *)phase files:(NSUInteger)files count:(NSUInteger)count bytes:(NSUInteger)bytes total:(NSUInteger)total {
    NSUInteger percent=[phase isEqual:@"complete"] ? 100 : total ? MIN(100,bytes*100/total) : 0;
    dispatch_async(dispatch_get_main_queue(),^{
        self.progress=@{@"phase":phase,@"processedFiles":@(files),@"totalFiles":@(count),@"downloadedBytes":@(bytes),@"totalDownloadBytes":@(total),@"percent":@(percent)};
        [self.panel update:percent phase:phase];
    });
}
- (void)finishUI:(BOOL)success { [self.panel complete:success];self.panel=nil; }
- (void)reserve:(NSDictionary *)incoming {
    // Protect the entire launch snapshot and the last committed release. Only
    // content not referenced by either or the incoming release can be evicted.
    NSMutableSet *keep=[NSMutableSet set]; for(NSDictionary *e in self.launch.allValues)[keep addObject:e[@"sha256"]];
    @try { if(self.state[@"envelope"]){NSDictionary *outer=HUJSON(HUDecode(self.state[@"envelope"],2*HUEnvelopeMax)); NSDictionary *p=HUJSON(HUDecode(outer[@"payload"],HUEnvelopeMax)); for(NSDictionary *e in p[@"files"])if(HUMatches(e[@"sha256"],@"^[0-9a-f]{64}$"))[keep addObject:e[@"sha256"]];} }@catch(NSException *e){HURequire(NO,@"Cannot read existing release cache references");}
    for(NSDictionary *e in incoming[@"files"])[keep addObject:e[@"sha256"]];
    NSFileManager *fm=NSFileManager.defaultManager; NSURL *dir=[self.directory URLByAppendingPathComponent:@"blobs" isDirectory:YES];
    NSArray<NSURL *> *items=[fm contentsOfDirectoryAtURL:dir includingPropertiesForKeys:@[NSURLFileSizeKey] options:0 error:NULL]; HURequire(items!=nil,@"Cannot inspect cache");
    NSUInteger used=0; for(NSURL *u in items){if(![keep containsObject:u.lastPathComponent])HURequire([fm removeItemAtURL:u error:NULL],@"Cannot clean unused cache");else{NSNumber *n=nil;HURequire([u getResourceValue:&n forKey:NSURLFileSizeKey error:NULL],@"Cannot inspect cache size");HURequire(n.unsignedLongLongValue<=HUCacheMax-used,@"Cache size exceeded");used+=n.unsignedIntegerValue;}}
    NSMutableSet *seen=[NSMutableSet set]; for(NSDictionary *e in incoming[@"files"]){if([seen containsObject:e[@"sha256"]])continue;[seen addObject:e[@"sha256"]];if(![self validBlob:e]){NSUInteger size=[e[@"size"] unsignedIntegerValue];HURequire(size<=HUCacheMax-used,@"Cache limit reached; current release retained");used+=size;}}
}
- (NSDictionary *)install:(NSString *)endpoint {
    [self active]; NSURLComponents *u=[self endpoint:endpoint];
    NSData *envelope=HURequest(u.URL,HUEnvelopeMax,YES,nil);
    if(!envelope)return @{@"status":@"no-update",@"restartRequired":@NO};
    NSString *digest=nil; NSDictionary *p=[self verify:envelope digest:&digest];
    long long seq=HUInt(p[@"sequence"]), old=self.state[@"sequence"] ? HUInt(self.state[@"sequence"]) : 0;
    HURequire(seq>=old && (seq!=old || [digest isEqual:self.state[@"digest"]]),@"Replay or conflicting release rejected");
    NSArray *files=p[@"files"]; NSMutableDictionary *unique=[NSMutableDictionary dictionary]; NSUInteger total=0;
    for(NSDictionary *e in files)if(!unique[e[@"sha256"]]){unique[e[@"sha256"]]=e;if(![self validBlob:e])total+=[e[@"size"] unsignedIntegerValue];}
    BOOL changed=seq!=old || ![digest isEqual:self.state[@"digest"]]; BOOL repair=!changed && (total>0 || self.launch.count!=files.count || ![self.launchSequence isEqual:@(seq)]);
    if(!changed && !repair)return @{@"status":@"already-applied",@"sequence":@(seq),@"restartRequired":@NO,@"cached":@YES,@"fileCount":@(files.count)};
    if((changed || repair) && ![self confirm:total repair:repair]){HUMain(^{self.declined=YES;});return @{@"status":@"deferred",@"sequence":@(seq),@"restartRequired":@NO};}
    [self active]; if(changed || repair)[self showProgress];
    [self reserve:p]; NSUInteger bytes=0,downloaded=0,reused=0,processed=0; NSTimeInterval deadline=NSProcessInfo.processInfo.systemUptime+300;
    for(NSDictionary *e in files){ @autoreleasepool {
        [self active]; HURequire(NSProcessInfo.processInfo.systemUptime<deadline,@"Update download deadline exceeded");
        if(![self validBlob:e]){
            NSURLComponents *bu=[u copy]; bu.queryItems=[bu.queryItems arrayByAddingObject:[NSURLQueryItem queryItemWithName:@"blob" value:e[@"sha256"]]];
            NSUInteger size=[e[@"size"] unsignedIntegerValue],patchBytes=0;
            NSData *data=HUAdvancedTryDelta(e,self.bundleWWW,self.directory,u,&patchBytes);bytes+=patchBytes;
            if(!data){
                NSUInteger base=bytes; __block NSUInteger lastPercent=NSUIntegerMax;
                data=HURequest(bu.URL,size,NO,^(NSUInteger n){NSUInteger pct=total ? (base+n)*100/total : 0;if(pct!=lastPercent){lastPercent=pct;[self updateProgress:@"downloading" files:processed count:files.count bytes:base+n total:total];}});bytes+=size;
            }
            HURequire(data.length==size && [HUHash(data) isEqual:e[@"sha256"]],@"Downloaded file hash or size mismatch");
            [self active];HURequire([data writeToURL:[self blob:e[@"sha256"]] options:NSDataWritingAtomic error:NULL],@"Cannot save verified file");downloaded++;
        }else reused++;
        processed++;[self updateProgress:@"verifying" files:processed count:files.count bytes:bytes total:total];
    }}
    [self active]; HURequire(HUInt(p[@"expires"])>HUNow() && NSProcessInfo.processInfo.systemUptime<deadline,@"Release expired or deadline exceeded");
    // Recheck every signed file before the single atomic state commit.
    for(NSDictionary *e in files){@autoreleasepool{HURequire([self validBlob:e],@"Verified file no longer available");}}
    NSDictionary *next=@{@"sequence":@(seq),@"digest":digest,@"envelope":[envelope base64EncodedStringWithOptions:0]};
    NSData *state=[NSJSONSerialization dataWithJSONObject:next options:0 error:NULL];
    HURequire(state && [state writeToURL:[self.directory URLByAppendingPathComponent:@"state.json"] options:NSDataWritingAtomic error:NULL],@"Cannot commit release");
    self.state=next;
    [self updateProgress:@"complete" files:files.count count:files.count bytes:bytes total:total];
    if(changed || repair)HUMain(^{self.staged=YES;[self finishUI:YES];});
    return @{@"status":@"applied",@"mode":@"manifest-replacement",@"sequence":@(seq),@"cached":@NO,@"restartRequired":((changed||repair)?@YES:@NO),@"fileCount":@(files.count),@"downloadedFiles":@(downloaded),@"downloadedBytes":@(bytes),@"reusedFiles":@(reused)};
}
// Cordova 8's supported scheme interception preserves the existing origin,
// native bridge and original relative paths. The immutable launch map is never
// replaced during a session; a manual relaunch is the only activation step.
- (BOOL)overrideSchemeTask:(id<WKURLSchemeTask>)task {
    NSURLRequest *req=task.request;NSURL *url=req.URL;
    if(self.startupError || ![url.scheme.lowercaseString isEqual:self.scheme.lowercaseString] || ![url.host.lowercaseString isEqual:self.host] || url.port || url.user || url.password || ![req.HTTPMethod isEqual:@"GET"])return NO;
    NSString *path=url.path ?: @"";if([path hasPrefix:@"/"])path=[path substringFromIndex:1]; if(!path.length || !path.pathExtension.length)path=self.startPage;
    if(!HUPath(path)&&!HUAdvancedWrapperPath(path))return NO;
    NSDictionary *entry=self.launch[path];
    if(!entry)return NO;
    self.interceptedRequests++;
    NSURL *file=[self blob:entry[@"sha256"]];
    NSObject *token=[NSObject new];[self.tasks setObject:token forKey:task];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        NSData *data=HUFile(file,HUBlobMax);
        if(entry && (!data || data.length!=[entry[@"size"] unsignedLongLongValue] || ![HUHash(data) isEqual:entry[@"sha256"]]))data=nil;
        // Preserve single-byte-range requests (e.g. browser resource readers).
        NSUInteger start=0,end=data.length ? data.length-1 : 0;NSInteger code=200;
        NSString *range=[req valueForHTTPHeaderField:@"Range"];
        if(range && data){
            NSRegularExpression *re=[NSRegularExpression regularExpressionWithPattern:@"^bytes=([0-9]*)-([0-9]*)$" options:0 error:NULL]; NSTextCheckingResult *m=[re firstMatchInString:range options:0 range:NSMakeRange(0,range.length)];
            if(!m || !data.length)code=416;else{
                NSString *a=[range substringWithRange:[m rangeAtIndex:1]],*b=[range substringWithRange:[m rangeAtIndex:2]];
                if(!a.length){unsigned long long n=b.longLongValue;if(!n)code=416;else{start=n>=data.length?0:data.length-(NSUInteger)n;code=206;}}
                else{unsigned long long x=a.longLongValue,y=b.length?b.longLongValue:end;if(x>=data.length || y<x)code=416;else{start=(NSUInteger)x;end=(NSUInteger)MIN(y,end);code=206;}}
            }
        }
        dispatch_async(dispatch_get_main_queue(),^{
            if([self.tasks objectForKey:task]!=token)return;
            if(!data){[task didFailWithError:[NSError errorWithDomain:@"HotUpdate" code:1 userInfo:@{NSLocalizedDescriptionKey:@"Verified asset unavailable"}]];}
            else{
                NSUInteger length=code==416?0:(data.length?end-start+1:0);
                NSMutableDictionary *headers=[@{@"Content-Type":HUMime(path),@"Cache-Control":@"no-store, no-cache, must-revalidate",@"Content-Length":[NSString stringWithFormat:@"%lu",(unsigned long)length],@"Accept-Ranges":@"bytes"} mutableCopy];
                headers[@"X-HotUpdate-Sequence"]=[self.launchSequence stringValue] ?: @"0";
                if(code==206)headers[@"Content-Range"]=[NSString stringWithFormat:@"bytes %lu-%lu/%lu",(unsigned long)start,(unsigned long)end,(unsigned long)data.length];
                if(code==416)headers[@"Content-Range"]=[NSString stringWithFormat:@"bytes */%lu",(unsigned long)data.length];
                [task didReceiveResponse:[[NSHTTPURLResponse alloc] initWithURL:url statusCode:code HTTPVersion:@"HTTP/1.1" headerFields:headers]];
                if(length && [self.tasks objectForKey:task]==token)[task didReceiveData:start==0 && length==data.length?data:[data subdataWithRange:NSMakeRange(start,length)]];
                if([self.tasks objectForKey:task]==token){
                    if(code!=416){[self.servedPaths addObject:path];NSLog(@"[HotUpdate] Served %@ from sequence %@",path,self.launchSequence);}
                    [task didFinish];
                }
            }
            [self.tasks removeObjectForKey:task];
        });
    });return YES;
}
- (void)stopSchemeTask:(id<WKURLSchemeTask>)task { [self.tasks removeObjectForKey:task]; }
- (void)dispose { self.disposed=YES;[self.tasks removeAllObjects];HUUpdatePanel *p=self.panel;void (^decision)(BOOL)=p.decision;p.decision=nil;if(decision)decision(NO);[p dismissViewControllerAnimated:NO completion:nil];self.panel=nil;[super dispose]; }
@end
