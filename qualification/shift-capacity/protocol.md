# Shift-capacity replay with Kumo-Tabular-S

This is the Kumo-versus-rule comparison specified in the original third-cohort protocol. The frozen protocol's SHA-256 was `06869565fa3329032f304b44fc0f897f09cd063ca25adaf70f8a120f6a97a098`. The cohort, cutoffs, model settings and scoring rules below reproduce that comparison.

1. Rank organizations by the number of incident openings observed on June 3–4, 2024. Enroll volume ranks 129–192, disjoint from the previous two panels. Count each site's incident at its first observed timestamp in the combined GUIDE training and test files.
2. At 90 minutes into each six-hour shift, forecast the total new incidents in the remaining 270 minutes. Use completed days from June 4 onward as context. Score all four shifts per site per day on June 10–16. The two preceding days serve as warm-up forecasts.
3. Run the historical ratio rule and the frozen small Kumo regression model. For Kumo, use one estimator, seed zero, numerical features and the 75th percentile of the total on a log1p scale. Convert each forecast to a nonnegative integer by rounding up. Average the two capacities 50:50 and round up again.
4. Charge three units per incident above planned capacity and one per unused slot. Divide each site's loss by its average shift volume during enrollment (with a floor of one), then average across sites. Report the raw counts and the relative cost reduction for the blend against the local rule, with a paired 95% bootstrap interval over sites (5,000 draws, seed 37).
