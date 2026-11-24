#import <AppKit/AppKit.h>
#include <stdint.h>

int clipboard_write(const void *bytes, long length, int64_t *count) {
    @autoreleasepool {
        @try {
            NSString *value = [[NSString alloc] initWithBytes:(bytes ?: "") length:(NSUInteger)length encoding:NSUTF8StringEncoding];
            if (!value) return 0;
            NSPasteboard *board = [NSPasteboard generalPasteboard];
            NSArray *types = @[NSPasteboardTypeString, @"org.nspasteboard.ConcealedType", @"org.nspasteboard.TransientType"];
            if ([board declareTypes:types owner:nil] == 0) return 0;
            BOOL ok = [board setString:value forType:NSPasteboardTypeString];
            ok = [board setData:[NSData data] forType:@"org.nspasteboard.ConcealedType"] && ok;
            ok = [board setData:[NSData data] forType:@"org.nspasteboard.TransientType"] && ok;
            if (!ok) { [board clearContents]; return 0; }
            *count = (int64_t)[board changeCount];
            return 1;
        } @catch (NSException *exception) { (void)exception; return 0; }
    }
}

int clipboard_clear_if_unchanged(int64_t count, int *cleared) {
    @autoreleasepool {
        @try {
            NSPasteboard *board = [NSPasteboard generalPasteboard];
            *cleared = 0;
            if ((int64_t)[board changeCount] == count) { [board clearContents]; *cleared = 1; }
            return 1;
        } @catch (NSException *exception) { (void)exception; return 0; }
    }
}
