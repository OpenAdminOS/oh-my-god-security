// Linked only into the native test binary. All requests target this process.
#import <Cocoa/Cocoa.h>

__attribute__((constructor)) static void observeJob(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSDictionary *env = NSProcessInfo.processInfo.environment;
        NSString *home = env[@"OMGS_HOME"];
        BOOL helper = [env[@"WHEN"] isEqual:@"helper"];
        [NSTimer scheduledTimerWithTimeInterval:0.001 repeats:YES block:^(NSTimer *timer) {
            if (helper) {
                if (![NSFileManager.defaultManager fileExistsAtPath:[home stringByAppendingPathComponent:@"started"]]) return;
            } else {
                NSData *first = [NSData dataWithContentsOfFile:[home stringByAppendingPathComponent:@"paper/note0"]];
                if (![first isEqual:[@"new\n" dataUsingEncoding:NSUTF8StringEncoding]]) return;
                NSFileHandle *second = [NSFileHandle fileHandleForReadingAtPath:[home stringByAppendingPathComponent:@"paper/note1"]];
                if (![[second readDataOfLength:4] isEqual:[@"old\n" dataUsingEncoding:NSUTF8StringEncoding]]) abort();
                [second closeFile];
            }
            [timer invalidate];
            [@"ready" writeToFile:[home stringByAppendingPathComponent:@"quitting"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
            if ([env[@"QUIT"] isEqual:@"menu"]) {
                NSMenu *menu = [NSApp.mainMenu itemAtIndex:0].submenu;
                NSInteger i = [menu indexOfItemWithTitle:@"Quit OMGS"];
                if (i < 0 || ![[menu itemAtIndex:i].keyEquivalent isEqual:@"q"]) abort();
                [menu performActionForItemAtIndex:i];
            } else if ([env[@"QUIT"] isEqual:@"terminate"]) {
                [NSApp terminate:nil];
            } else {
                int sig = [env[@"QUIT"] isEqual:@"sigterm"] ? SIGTERM :
                          [env[@"QUIT"] isEqual:@"sigint"] ? SIGINT : SIGHUP;
                kill(getpid(), sig);
            }
        }];
    });
}
