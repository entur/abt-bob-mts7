package no.entur.abt.bob.mts7.mtb;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.dataformat.cbor.CBORFactory;
import com.fasterxml.jackson.dataformat.cbor.CBORGenerator;
import com.fasterxml.jackson.dataformat.cbor.CBORParser;

public class CborArrayLengthEncodingTest {

	// every count up to 32k, which includes the boundaries 23 / 24 and 255 / 256; the larger boundaries are covered by testTwoAroundEveryBoundary
	private static final int MAX_COUNT = 32 * 1024;

	// the largest count of each length encoding, and zero
	private static final long[] BOUNDARIES = { 0, 23, 0xFFL, 0xFFFFL, 0xFFFFFFFFL, Long.MAX_VALUE };

	private final CBORFactory cborFactory = new CBORFactory();

	@Test
	public void testEveryCountFromZeroTo32k() throws Exception {
		for (int count = 0; count <= MAX_COUNT; count++) {
			assertCount(count);
		}
	}

	@Test
	public void testTwoAroundEveryBoundary() throws Exception {
		for (long boundary : BOUNDARIES) {
			for (int delta = -2; delta <= 2; delta++) {
				// past Long.MAX_VALUE, the count overflows to a negative number
				long count = boundary + delta;
				if (count < 0) {
					assertNegativeCount(count);
				} else {
					assertCount(count);
				}
			}
		}
	}

	@Test
	public void testInitialByteWhichIsNotAnArray() {
		// byte string, map, reserved additional information 28 to 30
		for (int initialByte : new int[] { 0x40, 0xA0, 0x9C, 0x9D, 0x9E }) {
			assertNull(CborArrayLengthEncoding.of(initialByte), Integer.toHexString(initialByte));
		}
	}

	private void assertCount(long count) throws IOException {
		CborArrayLengthEncoding shortest = CborArrayLengthEncoding.shortest(count);
		if (count <= Integer.MAX_VALUE) {
			assertArrayEquals(jacksonHeader((int) count), header(shortest, count), () -> "shortest header for count " + count);
		}

		for (CborArrayLengthEncoding encoding : CborArrayLengthEncoding.values()) {
			if (!encoding.canHold(count)) {
				// only encodings shorter than the shortest cannot hold the count
				assertTrue(encoding.ordinal() < shortest.ordinal(), () -> encoding + " for count " + count);
				assertThrows(IllegalArgumentException.class, () -> header(encoding, count), () -> encoding + " for count " + count);
				continue;
			}

			byte[] header = header(encoding, count);
			assertEquals(headerLength(encoding), header.length, () -> encoding + " for count " + count);
			assertEquals(encoding, CborArrayLengthEncoding.of(header[0]), () -> encoding + " for count " + count);
			if (!encoding.isIndefiniteLength()) {
				assertEquals(count, readCount(header), () -> encoding + " for count " + count);
			}

			if (count <= Integer.MAX_VALUE) {
				// Jackson reads the same count from the header
				try (CBORParser parser = cborFactory.createParser(header)) {
					assertEquals(JsonToken.START_ARRAY, parser.nextToken(), () -> encoding + " for count " + count);
					if (encoding.isIndefiniteLength()) {
						assertFalse(parser.getParsingContext().hasExpectedLength(), () -> encoding + " for count " + count);
					} else {
						assertEquals(count, parser.getParsingContext().getExpectedLength(), () -> encoding + " for count " + count);
					}
				}
			}
		}
	}

	private static void assertNegativeCount(long count) {
		assertThrows(IllegalArgumentException.class, () -> CborArrayLengthEncoding.shortest(count), () -> "count " + count);
		for (CborArrayLengthEncoding encoding : CborArrayLengthEncoding.values()) {
			assertFalse(encoding.canHold(count), () -> encoding + " for count " + count);
			assertThrows(IllegalArgumentException.class, () -> header(encoding, count), () -> encoding + " for count " + count);
		}
	}

	private static byte[] header(CborArrayLengthEncoding encoding, long count) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		encoding.writeHeader(out, count);
		return out.toByteArray();
	}

	// the count in the initial byte, or big-endian in the bytes after it
	private static long readCount(byte[] header) {
		int additional = header[0] & 0x1F;
		if (additional < 24) {
			return additional;
		}
		long count = 0;
		for (int i = 1; i < header.length; i++) {
			count = (count << 8) | (header[i] & 0xFF);
		}
		return count;
	}

	private byte[] jacksonHeader(int count) throws IOException {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		// not closed, as the array has no elements
		CBORGenerator generator = cborFactory.createGenerator(out);
		generator.writeStartArray(null, count);
		generator.flush();
		return out.toByteArray();
	}

	private static int headerLength(CborArrayLengthEncoding encoding) {
		switch (encoding) {
		case ONE_BYTE:
		case INDEFINITE_LENGTH:
			return 1;
		case TWO_BYTES:
			return 2;
		case THREE_BYTES:
			return 3;
		case FIVE_BYTES:
			return 5;
		case NINE_BYTES:
			return 9;
		default:
			throw new IllegalArgumentException(encoding.toString());
		}
	}
}
