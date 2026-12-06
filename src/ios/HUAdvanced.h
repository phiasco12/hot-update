// Optional signed-release extensions. Include after HURequest, HUFile, HUHash,
// HUInt, HUMatches and HURequire in the existing native implementation.
static const NSUInteger HUAdvancedMax = 8*1024*1024;
static const NSUInteger HUInventoryMax = 1024*1024;
static const NSUInteger HUConfigMax = 64*1024;
static NSString *const HUInventoryPath = @"hotupdate-native-inventory.json";
static NSString *const HUConfigPath = @"hotupdate-plugin-config.json";
static BOOL HUAdvancedWrapperPath(id path) {
    if(!HUMatches(path,@"^plugins/[A-Za-z0-9_-][A-Za-z0-9_.-]*/[A-Za-z0-9_./-]+\\.js$")||[path length]>240)return NO;
    NSArray *parts=[path componentsSeparatedByString:@"/"];
    for(NSString *part in parts)if(!part.length||[part isEqual:@"."]||[part isEqual:@".."])return NO;
    NSString *pkg=[parts[1] lowercaseString];
    return ![@[@"cordova-plugin-company-hot-update",@"hot-update",@"hot-update-capacitor"] containsObject:pkg];
}
static BOOL HUAdvancedReserved(id path) {
    if(![path isKindOfClass:NSString.class])return NO;
    NSString *p=[path lowercaseString];return [p isEqual:HUInventoryPath]||[p isEqual:HUConfigPath];
}
static BOOL HUAdvancedProtected(NSString *path) {
    NSString *p=path.lowercaseString;
    return [@[@"cordova.js",@"cordova_plugins.js",@"capacitor.js",@"capacitor.config.json",@"capacitor.plugins.json",HUInventoryPath] containsObject:p]||[p hasPrefix:@"__hotupdate__/"];
}
static NSString *HUAdvancedInventoryName(NSString *framework) {return [framework isEqual:@"cordova"]?@"cordova_plugins.js":HUInventoryPath;}
static BOOL HUAdvancedMatches(NSData *data,NSUInteger size,NSString *hash) {
    return data&&size>0&&size<=HUAdvancedMax&&data.length==size&&HUMatches(hash,@"^[0-9a-f]{64}$")&&[HUHash(data) isEqual:hash];
}
static BOOL HUAdvancedEntry(NSDictionary *e,BOOL ordinaryAllowed,NSURL *bundle,NSString *framework) {
    NSString *path=e[@"path"];
    if(!e[@"compat"])return ordinaryAllowed&&!HUAdvancedReserved(path);
    NSDictionary *c=e[@"compat"];
    HURequire([path isKindOfClass:NSString.class]&&[c isKindOfClass:NSDictionary.class]&&HUInt(c[@"format"])==1&&[c[@"framework"] isEqual:framework],@"Plugin update targets a different native framework");
    NSString *mode=c[@"mode"];
    if([mode isEqual:@"plugin"]){
        HURequire((ordinaryAllowed||HUAdvancedWrapperPath(path))&&!HUAdvancedProtected(path)&&!HUAdvancedReserved(path)&&[path.lowercaseString hasSuffix:@".js"],@"Protected or invalid plugin JavaScript path");
        if([path.lowercaseString hasPrefix:@"plugins/"])HURequire(HUAdvancedWrapperPath(path),@"Protected plugin wrapper");
        long long originalSize=HUInt(c[@"original_size"]),size=HUInt(e[@"size"]);
        HURequire(originalSize>0&&originalSize<=HUAdvancedMax&&size>0&&size<=HUAdvancedMax,@"Invalid plugin file size");
        NSData *original=HUFile([bundle URLByAppendingPathComponent:path],(NSUInteger)originalSize);
        HURequire(HUAdvancedMatches(original,(NSUInteger)originalSize,c[@"original_sha256"]),@"Plugin compatibility: original bundled JavaScript does not match");
    }else if([mode isEqual:@"config"]){
        long long size=HUInt(e[@"size"]);
        HURequire([path isEqual:HUConfigPath]&&!e[@"delta"]&&size>0&&size<=HUConfigMax,@"Invalid remote configuration path or size");
    }else HURequire(NO,@"Unknown compatibility mode");
    NSDictionary *required=c[@"required"];
    HURequire([required isKindOfClass:NSDictionary.class]&&required.count<=256&&(![mode isEqual:@"plugin"]||required.count>0),@"Invalid plugin requirements");
    if(HUAdvancedWrapperPath(path))HURequire(required[[path componentsSeparatedByString:@"/"][1]]!=nil,@"Owning plugin requirement missing");
    long long invSize=HUInt(c[@"inventory_size"]);
    HURequire(invSize>0&&invSize<=HUInventoryMax,@"Invalid build inventory size");
    NSData *inventory=HUFile([bundle URLByAppendingPathComponent:HUAdvancedInventoryName(framework)],(NSUInteger)invSize);
    HURequire(HUAdvancedMatches(inventory,(NSUInteger)invSize,c[@"inventory_sha256"]),@"Plugin compatibility: installed build inventory does not match");
    return YES;
}
static NSData *HUAdvancedTryDelta(NSDictionary *e,NSURL *bundle,NSURL *directory,NSURLComponents *endpoint,NSUInteger *transferred) {
    if(!e[@"delta"])return nil;
    @try {
        NSDictionary *d=e[@"delta"];
        HURequire([d isKindOfClass:NSDictionary.class]&&HUInt(d[@"format"])==1,@"Invalid partial update format");
        long long bs=HUInt(d[@"base_size"]),ps=HUInt(d[@"patch_size"]),os=HUInt(e[@"size"]),prefix=HUInt(d[@"prefix"]),suffix=HUInt(d[@"suffix"]);
        HURequire(bs>0&&bs<=HUAdvancedMax&&ps>0&&ps<os&&os<=HUAdvancedMax&&prefix<=bs&&suffix<=bs&&prefix+suffix<=bs&&prefix+suffix+ps==os,@"Invalid partial update bounds");
        NSString *baseHash=d[@"base_sha256"],*patchHash=d[@"patch_sha256"],*outputHash=e[@"sha256"];
        HURequire(HUMatches(baseHash,@"^[0-9a-f]{64}$")&&HUMatches(patchHash,@"^[0-9a-f]{64}$")&&HUMatches(outputHash,@"^[0-9a-f]{64}$"),@"Invalid partial update hashes");
        NSURL *blobs=[directory URLByAppendingPathComponent:@"blobs" isDirectory:YES];
        NSData *base=HUFile([blobs URLByAppendingPathComponent:baseHash],(NSUInteger)bs);
        if(!HUAdvancedMatches(base,(NSUInteger)bs,baseHash))base=HUFile([bundle URLByAppendingPathComponent:e[@"path"]],(NSUInteger)bs);
        if(!HUAdvancedMatches(base,(NSUInteger)bs,baseHash))return nil;
        NSURLComponents *url=[endpoint copy];url.queryItems=[url.queryItems arrayByAddingObject:[NSURLQueryItem queryItemWithName:@"blob" value:patchHash]];
        NSData *patch=HURequest(url.URL,(NSUInteger)ps,NO,nil);
        if(transferred)*transferred+=patch.length;
        HURequire(HUAdvancedMatches(patch,(NSUInteger)ps,patchHash),@"Partial blob integrity check failed");
        NSMutableData *result=[NSMutableData dataWithCapacity:(NSUInteger)os];const uint8_t *b=base.bytes;
        if(prefix)[result appendBytes:b length:(NSUInteger)prefix];[result appendData:patch];
        if(suffix)[result appendBytes:b+(NSUInteger)(bs-suffix) length:(NSUInteger)suffix];
        HURequire(HUAdvancedMatches(result,(NSUInteger)os,outputHash),@"Reconstructed file integrity check failed");
        return result;
    }@catch(NSException *error){return nil;} // Verified full-file fallback.
}
static NSDictionary *HUAdvancedParseInventory(NSData *data) {
    NSDictionary *value=HUJSON(data);
    HURequire(HUInt(value[@"schema"])==1&&[value[@"framework"] isEqual:@"capacitor"]&&[value[@"plugins"] isKindOfClass:NSDictionary.class]&&[value[@"plugins"] count]<=256,@"Invalid Capacitor build inventory");
    return value;
}
static NSDictionary *HUAdvancedBuildInventory(NSURL *bundle,NSString *framework) {
    NSString *name=HUAdvancedInventoryName(framework);NSData *data=HUFile([bundle URLByAppendingPathComponent:name],HUInventoryMax);
    HURequire(data&&data.length>0,@"Original build inventory unavailable; bundle the required inventory file");
    if([framework isEqual:@"capacitor"])HUAdvancedParseInventory(data);
    return @{@"framework":framework,@"fileName":name,@"base64":[data base64EncodedStringWithOptions:0],@"sha256":HUHash(data)};
}
static NSDictionary *HUAdvancedRemoteConfig(NSURL *bundle,NSURL *directory,NSDictionary *launch) {
    NSDictionary *entry=launch[HUConfigPath];NSData *data=nil;
    if(entry){
        NSURL *file=[[directory URLByAppendingPathComponent:@"blobs" isDirectory:YES] URLByAppendingPathComponent:entry[@"sha256"]];
        data=HUFile(file,HUConfigMax);HURequire(HUAdvancedMatches(data,[entry[@"size"] unsignedIntegerValue],entry[@"sha256"]),@"Verified remote configuration unavailable");
    }else{
        NSURL *file=[bundle URLByAppendingPathComponent:HUConfigPath];
        if(![NSFileManager.defaultManager fileExistsAtPath:file.path])return @{@"schema":@1,@"plugins":@{}};
        data=HUFile(file,HUConfigMax);HURequire(data&&data.length>0,@"Invalid bundled remote configuration");
    }
    NSDictionary *config=HUJSON(data);
    HURequire(HUInt(config[@"schema"])==1&&[config[@"plugins"] isKindOfClass:NSDictionary.class]&&[config[@"plugins"] count]<=256,@"Invalid remote configuration schema");return config;
}
