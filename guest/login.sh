#!/bin/sh
set -eu
[ "$(id -un)" = "@USER@" ] || exit 0
flag="$HOME/Library/Preferences/.mago-applied"
[ ! -e "$flag" ] || exit 0
defaults write com.apple.universalaccess reduceTransparency -bool true || true
defaults write com.apple.AdLib allowApplePersonalizedAdvertising -bool false || true
sleep 5
/usr/bin/osascript -l JavaScript <<'JXA'
ObjC.import('AppKit')
const file = $.NSURL.fileURLWithPath('/Library/Mago/solid.png')
const screen = $.NSScreen.mainScreen
const result = $.NSWorkspace.sharedWorkspace.setDesktopImageURLForScreenOptionsError(file,screen,$.NSDictionary.dictionary, null)
if (!result) throw new Error('wallpaper')
JXA
touch "$flag"
