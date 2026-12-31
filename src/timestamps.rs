//! Timestamp presentation shared by application logs and UTC views.

use std::fmt::{self, Display};
use time::OffsetDateTime;

pub(crate) fn utc_from_unix(seconds: u64) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp(i64::try_from(seconds).ok()?).ok()
}

/// Formats the calendar components in the supplied offset, to whole seconds.
pub(crate) fn date_time(dt: OffsetDateTime) -> impl Display {
    fmt::from_fn(move |f| {
        let (hour, minute, second) = dt.to_hms();
        write!(f, "{} {hour:02}:{minute:02}:{second:02}", dt.date())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{format_backup_timestamp, format_unix_date};

    #[test]
    fn utc_views_cross_midnight_at_the_same_second() {
        for (unix, date, clock) in [
            (1_704_067_199, "2023-12-31", "23:59:59"),
            (1_704_067_200, "2024-01-01", "00:00:00"),
        ] {
            assert_eq!(format_unix_date(unix), date);
            assert_eq!(format_backup_timestamp(unix), format!("{date} {clock} UTC"));
        }
    }

    #[test]
    fn out_of_range_seconds_keep_the_original_number() {
        for unix in [i64::MAX as u64, u64::MAX] {
            assert!(utc_from_unix(unix).is_none());
            assert_eq!(format_unix_date(unix), unix.to_string());
            assert_eq!(format_backup_timestamp(unix), unix.to_string());
        }
    }

    #[test]
    fn log_format_uses_the_supplied_offset_across_midnight() {
        let utc = OffsetDateTime::from_unix_timestamp(1_704_067_199).unwrap();
        let local = utc.to_offset(time::UtcOffset::from_hms(3, 0, 0).unwrap());
        assert_eq!(date_time(local).to_string(), "2024-01-01 02:59:59");
    }
}
