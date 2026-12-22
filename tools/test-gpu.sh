#!/bin/sh
# Run from a disposable Tahoe guest with the Command Line Tools installed.
set -eu

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# System Information reads the PCI model. Metal reports a compatibility name.
/usr/sbin/system_profiler SPDisplaysDataType
sdk=$(xcrun --sdk macosx --show-sdk-path)

cat > "$work/check.m" <<'OBJC'
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <stdio.h>
#include <stdint.h>

int main(void) {
    @autoreleasepool {
        id<MTLDevice> device = MTLCreateSystemDefaultDevice();
        if (!device) {
            fprintf(stderr, "No default Metal device\n");
            return 1;
        }
        printf("Metal device: %s\n", device.name.UTF8String);

        NSError *error = nil;
        NSString *source = @"#include <metal_stdlib>\n"
                           @"using namespace metal;\n"
                           @"kernel void fill(device uint *out [[buffer(0)]], uint index [[thread_position_in_grid]]) {"
                           @"    out[index] = 3u * index + 7u;"
                           @"}";
        id<MTLLibrary> library = [device newLibraryWithSource:source options:nil error:&error];
        id<MTLFunction> kernel = [library newFunctionWithName:@"fill"];
        if (!kernel) {
            NSLog(@"Metal shader compilation failed: %@", error);
            return 2;
        }

        const unsigned groups = 8;
        const unsigned threads = 32;
        const unsigned count = groups * threads;
        id<MTLComputePipelineState> pipeline = [device newComputePipelineStateWithFunction:kernel error:&error];
        id<MTLBuffer> data = [device newBufferWithLength:count * sizeof(uint32_t) options:MTLResourceStorageModeShared];
        id<MTLCommandQueue> queue = [device newCommandQueue];
        id<MTLCommandBuffer> commands = [queue commandBuffer];
        id<MTLComputeCommandEncoder> encoder = [commands computeCommandEncoder];
        if (!pipeline || !data || !encoder) {
            NSLog(@"Metal setup failed: %@", error);
            return 3;
        }

        [encoder setComputePipelineState:pipeline];
        [encoder setBuffer:data offset:0 atIndex:0];
        [encoder dispatchThreadgroups:MTLSizeMake(groups, 1, 1) threadsPerThreadgroup:MTLSizeMake(threads, 1, 1)];
        [encoder endEncoding];
        [commands commit];
        [commands waitUntilCompleted];
        if (commands.status != MTLCommandBufferStatusCompleted) {
            NSLog(@"GPU execution failed: %@", commands.error);
            return 4;
        }

        const uint32_t *values = data.contents;
        for (unsigned index = 0; index < count; index++) {
            if (values[index] != 3 * index + 7) {
                fprintf(stderr, "Incorrect GPU result at index %u\n", index);
                return 5;
            }
        }

        printf("Metal compute passed (%u results)\n", count);
        return 0;
    }
}
OBJC

xcrun --sdk macosx clang -fobjc-arc -isysroot "$sdk" -framework Foundation -framework Metal "$work/check.m" -o "$work/check"
"$work/check"
