#import <Cordova/CDVPlugin.h>
#import <WebKit/WebKit.h>
@interface CompanyHotUpdate : CDVPlugin <CDVPluginSchemeHandler>
- (void)getInfo:(CDVInvokedUrlCommand *)command;
- (void)getProgress:(CDVInvokedUrlCommand *)command;
- (void)getBuildInventory:(CDVInvokedUrlCommand *)command;
- (void)getRemotePluginConfig:(CDVInvokedUrlCommand *)command;
- (void)check:(CDVInvokedUrlCommand *)command;
@end
