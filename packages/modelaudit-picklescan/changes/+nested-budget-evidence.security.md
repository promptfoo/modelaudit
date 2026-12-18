PickleScan now distinguishes global references found after the opcode limit even when they share an offset. Stable identifiers in the messages help downstream reports retain separate findings across decoded streams and duplicate archive members.

If you also use ModelAudit, upgrade it with its dependencies and run `python -m pip check`. Earlier ModelAudit releases require PickleScan below 0.3.0 and can hide critical references when archive entries share a name and opcode offset. Rescan affected archives after upgrading.
