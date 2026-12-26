//! Robust statistics for log metrics: nearest-rank percentiles and error-burst detection with the
//! modified z-score (Iglewicz & Hoaglin, 1993; NIST/SEMATECH e-Handbook §1.3.5.17).
//!
//! The modified z-score uses the median and the median absolute deviation (MAD) instead of the
//! mean and standard deviation, so the burst being measured does not inflate its own baseline.
//! Scores above 3.5 are outliers. When more than half of the minutes have the same count the
//! MAD is 0; the score then falls back to the mean absolute deviation (scaled by 1.253314),
//! the convention used by IBM SPSS and others.

use crate::timeparse::MINUTE;

/// Nearest-rank percentile of sorted data (`p` in 0..=100).
pub fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

pub fn median(sorted: &[f64]) -> f64 {
    let n = sorted.len();
    if n == 0 {
        return 0.0;
    }
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    }
}

/// Modified z-scores of `xs`.
pub fn modified_z(xs: &[f64]) -> Vec<f64> {
    let mut s = xs.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let med = median(&s);
    let mut dev: Vec<f64> = xs.iter().map(|x| (x - med).abs()).collect();
    dev.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mad = median(&dev);
    if mad > 0.0 {
        return xs.iter().map(|x| 0.6745 * (x - med) / mad).collect();
    }
    let mean_ad = dev.iter().sum::<f64>() / dev.len().max(1) as f64;
    if mean_ad > 0.0 {
        return xs
            .iter()
            .map(|x| (x - med) / (1.253_314 * mean_ad))
            .collect();
    }
    vec![0.0; xs.len()]
}

pub const OUTLIER_Z: f64 = 3.5;

#[derive(Debug, Clone, PartialEq)]
pub struct Burst {
    pub start_ms: i64,
    pub end_ms: i64,
    pub bucket_ms: i64,
    pub peak: usize,
    pub peak_ms: i64,
    pub baseline: f64,
    pub z: f64,
    pub total: usize,
    /// Index (into the input) of the first event inside the burst: the likely trigger.
    pub first: usize,
    pub buckets: usize,
}

/// Finds the strongest error burst in a series of event times (milliseconds, any order).
/// Buckets are one minute wide (wider for long logs, at most 20 000 buckets); empty minutes count
/// as zero. A burst needs a peak bucket with modified z > 3.5, at least 5 events in that bucket
/// and at least 10 events in the burst window.
pub fn detect_burst(times: &[i64]) -> Option<Burst> {
    detect_burst_within(times, None)
}

/// As [`detect_burst`], with the timeline of the whole log (`span` = first and last timestamp
/// of any line). Quiet stretches before and after the errors then count as the baseline, so
/// an incident whose errors all fall in one minute is still found.
pub fn detect_burst_within(times: &[i64], span: Option<(i64, i64)>) -> Option<Burst> {
    if times.len() < 10 {
        return None;
    }
    let (mut min, mut max) = (*times.iter().min()?, *times.iter().max()?);
    if let Some((a, b)) = span {
        min = min.min(a);
        max = max.max(b);
    }
    let span = max - min;
    let per = span / 20_000 + 1;
    let bucket = MINUTE.max((per + MINUTE - 1) / MINUTE * MINUTE);
    let start = min.div_euclid(bucket) * bucket;
    let n = ((max - start) / bucket + 1) as usize;
    if n < 3 {
        return None;
    }
    let mut counts = vec![0usize; n];
    for &t in times {
        counts[((t - start) / bucket) as usize] += 1;
    }
    let xs: Vec<f64> = counts.iter().map(|&c| c as f64).collect();
    let z = modified_z(&xs);
    let (peak_i, &peak) = counts
        .iter()
        .enumerate()
        .max_by_key(|(i, &c)| (c, std::cmp::Reverse(*i)))?;
    if z[peak_i] <= OUTLIER_Z || peak < 5 {
        return None;
    }
    // Grow the window while neighbouring buckets are also unusual (one quiet bucket is bridged).
    let hot = |i: usize| z[i] > OUTLIER_Z || counts[i] * 2 >= peak;
    let (mut lo, mut hi) = (peak_i, peak_i);
    while lo > 0 && (hot(lo - 1) || (lo >= 2 && hot(lo - 2) && counts[lo - 1] > 0)) {
        lo -= 1;
    }
    while hi + 1 < n && (hot(hi + 1) || (hi + 2 < n && hot(hi + 2) && counts[hi + 1] > 0)) {
        hi += 1;
    }
    let total: usize = counts[lo..=hi].iter().sum();
    if total < 10 {
        return None;
    }
    let (w0, w1) = (start + lo as i64 * bucket, start + (hi as i64 + 1) * bucket);
    let first = times
        .iter()
        .enumerate()
        .filter(|(_, &t)| t >= w0 && t < w1)
        .min_by_key(|(i, &t)| (t, *i))
        .map(|(i, _)| i)?;
    let mut sorted = xs.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    Some(Burst {
        start_ms: w0,
        end_ms: w1,
        bucket_ms: bucket,
        peak,
        peak_ms: start + peak_i as i64 * bucket,
        baseline: median(&sorted),
        z: z[peak_i],
        total,
        first,
        buckets: n,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn percentiles_nearest_rank() {
        let v: Vec<f64> = (1..=100).map(|x| x as f64).collect();
        assert_eq!(percentile(&v, 50.0), 50.0);
        assert_eq!(percentile(&v, 95.0), 95.0);
        assert_eq!(percentile(&v, 99.0), 99.0);
        assert_eq!(percentile(&v, 100.0), 100.0);
        assert_eq!(percentile(&[7.0], 99.0), 7.0);
        assert_eq!(median(&[1.0, 2.0, 3.0, 4.0]), 2.5);
    }
    #[test]
    fn modified_z_flags_outlier_and_handles_zero_mad() {
        let z = modified_z(&[2.0, 3.0, 2.0, 3.0, 2.0, 40.0]);
        assert!(z[5] > 3.5 && z[0].abs() < 3.5);
        let z = modified_z(&[0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 30.0]);
        assert!(z[6] > 3.5, "{:?}", z);
        assert_eq!(modified_z(&[1.0, 1.0, 1.0]), vec![0.0; 3]);
    }
    #[test]
    fn burst_found_with_trigger_and_window() {
        // 1 error/minute for an hour, then 40 errors within minute 30-31.
        let mut t: Vec<i64> = (0..60).map(|m| m * MINUTE + 5_000).collect();
        let burst_start = 30 * MINUTE + 10_000;
        t.extend((0..40).map(|i| burst_start + i * 1_000));
        let b = detect_burst(&t).unwrap();
        assert_eq!(b.start_ms, 30 * MINUTE);
        assert!(b.total >= 40 && b.peak >= 30, "{:?}", b);
        assert_eq!(t[b.first], 30 * MINUTE + 5_000);
        assert!(b.z > 3.5);
    }
    #[test]
    fn steady_rate_is_not_a_burst() {
        let t: Vec<i64> = (0..300).map(|i| i * 12_000).collect(); // 5 per minute, evenly
        assert!(detect_burst(&t).is_none());
        assert!(detect_burst(&[0, 1, 2]).is_none());
        // All errors in one minute: invisible without the log's own timeline, found with it.
        let one: Vec<i64> = (0..40).map(|i| 30 * MINUTE + i * 1000).collect();
        assert!(detect_burst(&one).is_none());
        let b = detect_burst_within(&one, Some((0, 60 * MINUTE))).unwrap();
        assert_eq!((b.start_ms, b.total, b.first), (30 * MINUTE, 40, 0));
        // everything in one minute: no baseline to compare with
        let t: Vec<i64> = (0..50).map(|i| i * 100).collect();
        assert!(detect_burst(&t).is_none());
    }
    #[test]
    fn long_logs_use_wider_buckets() {
        let mut t: Vec<i64> = (0..30).map(|d| d * 86_400_000).collect(); // one per day for a month
        t.extend((0..50).map(|i| 15 * 86_400_000 + 3_600_000 + i * 500));
        let b = detect_burst(&t).unwrap();
        assert!(b.buckets <= 20_001 && b.bucket_ms >= MINUTE);
        assert!(b.total >= 50);
    }
}
