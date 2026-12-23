`modelaudit metadata --format json` now writes `null` instead of `NaN` or `Infinity`, which are not valid JSON. The standard deviation of float16 NumPy arrays no longer overflows.
