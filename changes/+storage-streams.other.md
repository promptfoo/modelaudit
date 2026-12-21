PickleScan accumulates storage evidence across pickle streams without holding every parse result in memory. Conflicts still invalidate trust and later streams still consume the shared opcode budget.
