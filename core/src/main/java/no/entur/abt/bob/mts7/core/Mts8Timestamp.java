package no.entur.abt.bob.mts7.core;

import java.time.DateTimeException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.format.ResolverStyle;
import java.time.temporal.ChronoField;

/**
 * The timestamps of the Mobile Ticket Specifications in the basic format (MTS8 section 2.2, a profile of ISO 8601:2004), which <code>exp</code> and
 * <code>nbf</code> of the Issuer Signature Protected Header have (MTS1 section 2.4): the date, <code>T</code>, the time with seconds and possibly a fraction
 * of a second, and an offset, which is <code>Z</code> or hours and minutes. For example <code>19850412T232050.52Z</code> and
 * <code>19961219T163957-0800</code>.
 * <p>
 * A timestamp always has an offset, so it is a point in time.
 */

public final class Mts8Timestamp {

	// thread safe
	private static final DateTimeFormatter BASIC = new DateTimeFormatterBuilder().appendValue(ChronoField.YEAR, 4)
			.appendValue(ChronoField.MONTH_OF_YEAR, 2)
			.appendValue(ChronoField.DAY_OF_MONTH, 2)
			.appendLiteral('T')
			.appendValue(ChronoField.HOUR_OF_DAY, 2)
			.appendValue(ChronoField.MINUTE_OF_HOUR, 2)
			.appendValue(ChronoField.SECOND_OF_MINUTE, 2)
			.optionalStart()
			.appendFraction(ChronoField.NANO_OF_SECOND, 1, 9, true)
			.optionalEnd()
			.appendOffset("+HHMM", "Z")
			.toFormatter()
			.withResolverStyle(ResolverStyle.STRICT);

	private Mts8Timestamp() {
	}

	/**
	 * Parse a timestamp in the basic format.
	 *
	 * @param timestamp the timestamp
	 * @return the point in time
	 * @throws IllegalArgumentException if the timestamp is not in the basic format, or not a time which exists (a second of 60, for a leap second, is not
	 *                                  accepted, and a fraction has at most nine digits)
	 */

	public static Instant parse(String timestamp) {
		if (timestamp == null) {
			throw new IllegalArgumentException("Expected a timestamp");
		}
		try {
			return OffsetDateTime.parse(timestamp, BASIC).toInstant();
		} catch (DateTimeException e) {
			throw new IllegalArgumentException("Timestamp " + timestamp + " is not in the basic format of MTS8, such as 20301231T235959Z", e);
		}
	}

}
