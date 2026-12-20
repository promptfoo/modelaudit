PickleScan now handles single and batched PyTorch dictionary writes together. A malformed operation that drops a storage reference still prevents trust in later tensor rebuilds.
