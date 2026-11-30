#import <Cordova/CDVPlugin.h>
@interface CompanyHotUpdate : CDVPlugin
- (void)getInfo:(CDVInvokedUrlCommand *)command;
- (void)apply:(CDVInvokedUrlCommand *)command;
@end
