package no.entur.abt.bob.mts7.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Instant;

import org.junit.jupiter.api.Test;

public class Mts8TimestampTest {

	@Test
	public void testUtc() {
		assertEquals(Instant.parse("2023-06-16T11:02:36Z"), Mts8Timestamp.parse("20230616T110236Z"));
	}

	@Test
	public void testFractionOfASecond() {
		// the first example of MTS8 section 2.2
		assertEquals(Instant.parse("1985-04-12T23:20:50.520Z"), Mts8Timestamp.parse("19850412T232050.52Z"));
	}

	@Test
	public void testOffsetBehindUtc() {
		// the second example of MTS8 section 2.2
		assertEquals(Instant.parse("1996-12-20T00:39:57Z"), Mts8Timestamp.parse("19961219T163957-0800"));
	}

	@Test
	public void testOffsetAheadOfUtc() {
		assertEquals(Instant.parse("2030-12-31T22:59:59Z"), Mts8Timestamp.parse("20301231T235959+0100"));
	}

	@Test
	public void testWithoutOffset() {
		// not a point in time
		assertThrows(IllegalArgumentException.class, () -> Mts8Timestamp.parse("20301231T235959"));
	}

	@Test
	public void testExtendedFormat() {
		// MTS8 section 2.3, which the header does not have
		assertThrows(IllegalArgumentException.class, () -> Mts8Timestamp.parse("2030-12-31T23:59:59Z"));
	}

	@Test
	public void testOffsetWithColon() {
		assertThrows(IllegalArgumentException.class, () -> Mts8Timestamp.parse("20301231T235959+01:00"));
	}

	@Test
	public void testWithoutSeconds() {
		assertThrows(IllegalArgumentException.class, () -> Mts8Timestamp.parse("20301231T2359Z"));
	}

	@Test
	public void testDateWhichDoesNotExist() {
		assertThrows(IllegalArgumentException.class, () -> Mts8Timestamp.parse("20300231T000000Z"));
	}

	@Test
	public void testDateOnly() {
		assertThrows(IllegalArgumentException.class, () -> Mts8Timestamp.parse("20301231"));
	}

	@Test
	public void testTextAfterTheTimestamp() {
		assertThrows(IllegalArgumentException.class, () -> Mts8Timestamp.parse("20301231T235959Z "));
	}

	@Test
	public void testEmpty() {
		assertThrows(IllegalArgumentException.class, () -> Mts8Timestamp.parse(""));
	}

	@Test
	public void testNull() {
		assertThrows(IllegalArgumentException.class, () -> Mts8Timestamp.parse(null));
	}

}
