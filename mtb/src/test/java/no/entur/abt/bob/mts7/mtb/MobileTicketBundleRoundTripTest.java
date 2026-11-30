package no.entur.abt.bob.mts7.mtb;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Arrays;

import org.junit.jupiter.api.Test;

/**
 * Encode and decode Mobile Ticket Bundles with every number of elements up to 4096, in every array length encoding which can hold it. The expected bytes are
 * encoded by the test itself, not by the writer.
 */

public class MobileTicketBundleRoundTripTest {

	// the elements of the Issuer Signed Ticket Bundle, including the signature
	private static final int MAX_COUNT = 4096;

	private static final int MAJOR_TYPE_BYTE_STRING = 2;
	private static final int MAJOR_TYPE_ARRAY = 4;

	private final MobileTicketBundleParser parser = new MobileTicketBundleParser();
	private final MobileTicketBundleWriter writer = new MobileTicketBundleWriter();

	@Test
	public void testEveryCountAndLengthEncodingFromZeroTo4096() throws Exception {
		// the Issuer Signature Protected Header first, so that the parser finds it at once, then empty Ticket Bundles, and the signature last
		byte[] header = writer.writeIssuerSignatureProtectedHeader(header());
		byte[][] all = new byte[MAX_COUNT][];
		Arrays.fill(all, MobileTicketBundleWriter.emptyTicketBundle());
		all[0] = header;
		byte[] signature = new byte[] { 0x03 };

		for (int count = 0; count <= MAX_COUNT; count++) {
			byte[][] elements = Arrays.copyOf(all, count);
			if (count > 0) {
				elements[count - 1] = signature;
			}
			byte[][] signedElements = Arrays.copyOf(elements, Math.max(0, count - 1));

			for (CborArrayLengthEncoding encoding : CborArrayLengthEncoding.values()) {
				if (encoding.canHold(count)) {
					assertEncodeAndDecode(encoding, elements, signedElements);
				}
			}
			assertEncodeNew(signedElements, elements);
		}
	}

	private void assertEncodeAndDecode(CborArrayLengthEncoding encoding, byte[][] elements, byte[][] signedElements) throws IOException {
		int count = elements.length;
		byte[] p = array(encoding, elements);
		byte[] container = container(p);

		if (count < 2) {
			// no signed element, or no signature
			IOException e = assertThrows(IOException.class, () -> parser.parse(container), () -> encoding + " for count " + count);
			assertFalse(e instanceof UnsupportedElementEncodingException, () -> encoding + " for count " + count);
			return;
		}

		// decode
		MobileTicketBundle bundle = parser.parse(container);
		assertEquals(encoding, bundle.getArrayLengthEncoding(), () -> encoding + " for count " + count);
		assertArrayEquals(signedElements, bundle.getSignedElements(), () -> encoding + " for count " + count);
		assertArrayEquals(elements[count - 1], bundle.getSignature(), () -> encoding + " for count " + count);
		assertArrayEquals(array(encoding, signedElements), bundle.getSignedData(), () -> encoding + " for count " + count);
		assertTrue(bundle.hasIssuerSignatureProtectedHeader(), () -> encoding + " for count " + count);

		// encode again, which keeps the length encoding which the issuer signed; the writer requires a Ticket Bundle after the header
		if (count >= 3) {
			assertArrayEquals(container, writer.write(bundle), () -> encoding + " for count " + count);
		}
	}

	private void assertEncodeNew(byte[][] signedElements, byte[][] elements) {
		int count = elements.length;
		if (count < 3) {
			return;
		}
		// a new bundle has the shortest length encoding of its signed data, which must hold the signature too
		MobileTicketBundle bundle = new MobileTicketBundle(signedElements, elements[count - 1], null);
		CborArrayLengthEncoding encoding = CborArrayLengthEncoding.shortest(signedElements.length);
		assertEquals(encoding, bundle.getArrayLengthEncoding(), () -> "count " + count);
		assertArrayEquals(array(encoding, signedElements), bundle.getSignedData(), () -> "count " + count);
		assertArrayEquals(writer.writeSignedData(signedElements), bundle.getSignedData(), () -> "count " + count);

		if (encoding.canHold(count)) {
			assertArrayEquals(container(array(encoding, elements)), writer.write(bundle), () -> "count " + count);
		} else {
			// 23 or 255 signed elements
			assertTrue(signedElements.length == 23 || signedElements.length == 255, () -> "count " + count);
			assertThrows(IllegalArgumentException.class, () -> writer.write(bundle), () -> "count " + count);
		}
	}

	/**
	 * Encode an array of byte strings with the given length encoding, independently of the writer.
	 */

	private static byte[] array(CborArrayLengthEncoding encoding, byte[][] elements) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		int array = MAJOR_TYPE_ARRAY << 5;
		long count = elements.length;
		switch (encoding) {
		case ONE_BYTE:
			out.write(array | (int) count);
			break;
		case TWO_BYTES:
			out.write(array | 24);
			writeBigEndian(out, count, 1);
			break;
		case THREE_BYTES:
			out.write(array | 25);
			writeBigEndian(out, count, 2);
			break;
		case FIVE_BYTES:
			out.write(array | 26);
			writeBigEndian(out, count, 4);
			break;
		case NINE_BYTES:
			out.write(array | 27);
			writeBigEndian(out, count, 8);
			break;
		case INDEFINITE_LENGTH:
			out.write(array | 31);
			break;
		default:
			throw new IllegalArgumentException(encoding.toString());
		}
		for (byte[] element : elements) {
			writeByteString(out, element);
		}
		if (encoding == CborArrayLengthEncoding.INDEFINITE_LENGTH) {
			out.write(0xFF);
		}
		return out.toByteArray();
	}

	/**
	 * Encode the MTB Container as the writer does: a map of two, with the major version "1" and the Issuer Signed Ticket Bundle, each in a byte string.
	 */

	private static byte[] container(byte[] p) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		// A2 "v" h'6131' "p"
		byte[] start = new byte[] { (byte) 0xA2, 0x61, 'v', 0x42, 0x61, '1', 0x61, 'p' };
		out.write(start, 0, start.length);
		writeByteString(out, p);
		return out.toByteArray();
	}

	// a byte string with the shortest length
	private static void writeByteString(ByteArrayOutputStream out, byte[] content) {
		int type = MAJOR_TYPE_BYTE_STRING << 5;
		int length = content.length;
		if (length < 24) {
			out.write(type | length);
		} else if (length <= 0xFF) {
			out.write(type | 24);
			writeBigEndian(out, length, 1);
		} else if (length <= 0xFFFF) {
			out.write(type | 25);
			writeBigEndian(out, length, 2);
		} else {
			out.write(type | 26);
			writeBigEndian(out, length, 4);
		}
		out.write(content, 0, length);
	}

	private static void writeBigEndian(ByteArrayOutputStream out, long value, int bytes) {
		for (int i = bytes - 1; i >= 0; i--) {
			out.write((int) (value >>> (8 * i)) & 0xFF);
		}
	}

	private static IssuerSignatureProtectedHeader header() {
		IssuerSignatureProtectedHeader header = new IssuerSignatureProtectedHeader();
		header.setAlg("ES256");
		header.setIid("10");
		header.setKid("10:test");
		header.setMiv("6");
		return header;
	}
}
