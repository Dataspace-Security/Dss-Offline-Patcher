package main

import "errors"

// errMarkedForDelete: the service was deleted while a program still had it
// open (typically the Services window). Windows then keeps it, shown as
// "Disabled", and refuses to start, change or recreate it until every handle
// is closed or the computer restarts.
var errMarkedForDelete = errors.New("the offpatch-agent service is marked for deletion: close the Services window (services.msc), Event Viewer and Task Manager, then run this again (or restart the computer)")

// exitMarkedForDelete is pmagent's exit code for errMarkedForDelete, so the
// enrollment scripts can say what to do.
const exitMarkedForDelete = 3
