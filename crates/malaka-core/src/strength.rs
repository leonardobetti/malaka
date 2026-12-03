//! Passphrase strength evaluation powered by `zxcvbn`.

use zxcvbn::Score;

/// Passphrase strength evaluation summary for UI strength meters.
///
/// Never stores or exposes the evaluated passphrase.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PassphraseStrength {
    /// Numeric strength score in `0..=4`.
    pub score: u8,
    /// Human-readable strength label (`"Very weak"` through `"Very strong"`).
    pub label: &'static str,
    /// Estimated offline slow-hashing crack time display string.
    pub crack_time_display: String,
    /// Optional primary warning explaining why the passphrase is weak.
    pub warning: Option<String>,
    /// Actionable improvement suggestions from `zxcvbn`.
    pub suggestions: Vec<String>,
}

/// Evaluates passphrase strength using `zxcvbn` without ever storing the passphrase.
///
/// # Examples
///
/// ```
/// let strength = malaka_core::evaluate_passphrase("correct-horse-battery-staple");
/// assert!(strength.score >= 3);
/// ```
#[must_use]
pub fn evaluate_passphrase(passphrase: &str) -> PassphraseStrength {
    let entropy = zxcvbn::zxcvbn(passphrase, &[]);
    let raw_score = entropy.score();
    let score = u8::from(raw_score);
    let label = score_label(raw_score);
    let crack_time_display = entropy
        .crack_times()
        .offline_slow_hashing_1e4_per_second()
        .to_string();

    let (warning, suggestions) = match entropy.feedback() {
        Some(feedback) => (
            feedback.warning().map(|w| w.to_string()),
            feedback
                .suggestions()
                .iter()
                .map(ToString::to_string)
                .collect(),
        ),
        None => (None, Vec::new()),
    };

    PassphraseStrength {
        score,
        label,
        crack_time_display,
        warning,
        suggestions,
    }
}

const fn score_label(score: Score) -> &'static str {
    match score {
        Score::Zero => "Very weak",
        Score::One => "Weak",
        Score::Two => "Fair",
        Score::Three => "Strong",
        Score::Four => "Very strong",
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores_weak_and_strong_passphrases() {
        let empty = evaluate_passphrase("");
        assert_eq!(empty.score, 0, "empty passphrase should score 0");
        assert_eq!(empty.label, "Very weak", "unexpected label for empty");
        assert!(
            !empty.crack_time_display.is_empty(),
            "crack_time_display should not be empty"
        );

        let common = evaluate_passphrase("password123");
        assert!(common.score <= 1, "common password should score <= 1");
        assert!(
            common.warning.is_some(),
            "common password should include warning"
        );

        let strong = evaluate_passphrase("correct-horse-battery-staple-91!");
        assert!(strong.score >= 3, "long passphrase should score >= 3");
        assert!(
            matches!(strong.label, "Strong" | "Very strong"),
            "unexpected strong label: {}",
            strong.label
        );
    }
}
