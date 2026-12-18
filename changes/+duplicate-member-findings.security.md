ModelAudit keeps distinct PickleScan global references when repeated members share a name and opcode offset. SARIF fingerprints for global references found after the opcode limit now include bounded Python identifiers, nesting depth and nearby execution evidence. They may appear new on the first comparison with an older report.

Upgrade ModelAudit first or update both packages together. Updating only PickleScan can leave an older ModelAudit hiding a critical reference. Rescan affected archives after upgrading.
