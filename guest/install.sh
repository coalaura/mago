state INSTALLER
trap - EXIT
"$soi" --volume "$vol" --agreetolicense --nointeraction --rebootdelay 10 || {
    echo "mago: startosinstall returned $?"
    state FAILEDINSTALLER
    shutdown -h now
    exit 1
}
