package no.entur.abt.bob.mts7.mtb;

import java.io.ByteArrayOutputStream;

/**
 * CBOR array (major type 4) headers in a given representation.
 * <p>
 * MTS1 (section 2.3) requires the issuer to use the same representation of the array when signing as when assembling the Issuer Signed Ticket Bundle, which has
 * one element more (the signature). So array headers are written with a given width, rather than the shortest.
 */

final class CborArrays {

	static final int MAJOR_TYPE_ARRAY = 4;
	static final int INDEFINITE = 31;
	static final int BREAK = 0xFF;

	private static final int ARRAY = MAJOR_TYPE_ARRAY << 5;

	private CborArrays() {
	}

	/**
	 * @param count the number of elements
	 * @return the additional information of the shortest header: the count itself below 24, otherwise 24, 25, 26 or 27 for the count in 1, 2, 4 or 8 bytes
	 */

	static int shortestAdditionalInformation(long count) {
		if (count < 24) {
			return (int) count;
		}
		if (count <= 0xFFL) {
			return 24;
		}
		if (count <= 0xFFFFL) {
			return 25;
		}
		if (count <= 0xFFFFFFFFL) {
			return 26;
		}
		return 27;
	}

	/**
	 * Write a definite length array header in the representation of the given additional information.
	 *
	 * @param out        the output
	 * @param count      the number of elements
	 * @param additional the additional information of a header in the representation to use
	 * @throws IllegalArgumentException if the count does not fit in the representation
	 */

	static void writeHeader(ByteArrayOutputStream out, long count, int additional) {
		if (additional < 24) {
			if (count >= 24) {
				throw new IllegalArgumentException("Count " + count + " does not fit in the initial byte of the array");
			}
			out.write(ARRAY | (int) count);
			return;
		}
		if (additional > 27) {
			throw new IllegalArgumentException("Unexpected additional information " + additional);
		}
		int length = 1 << (additional - 24);
		if (length < 8 && (count >>> (8 * length)) != 0) {
			throw new IllegalArgumentException("Count " + count + " does not fit in " + length + " bytes");
		}
		out.write(ARRAY | additional);
		for (int i = length - 1; i >= 0; i--) {
			out.write((int) (count >>> (8 * i)) & 0xFF);
		}
	}

	/**
	 * Append a data item to an encoded array, in the representation of the array.
	 *
	 * @param array the encoded array, of definite or indefinite length
	 * @param item  the encoded data item
	 * @return the encoded array with the item as its last element
	 * @throws IllegalArgumentException if the array is not an array, or one more element does not fit in its representation
	 */

	static byte[] append(byte[] array, byte[] item) {
		if (array.length == 0 || ((array[0] & 0xFF) >> 5) != MAJOR_TYPE_ARRAY) {
			throw new IllegalArgumentException("Expected an array");
		}
		ByteArrayOutputStream out = new ByteArrayOutputStream(array.length + item.length + 8);

		int additional = array[0] & 0x1F;
		if (additional == INDEFINITE) {
			if ((array[array.length - 1] & 0xFF) != BREAK) {
				throw new IllegalArgumentException("Expected an indefinite length array to end with a break");
			}
			out.write(array, 0, array.length - 1);
			out.write(item, 0, item.length);
			out.write(BREAK);
			return out.toByteArray();
		}

		int headerLength;
		long count;
		if (additional < 24) {
			headerLength = 1;
			count = additional;
		} else if (additional <= 27) {
			int length = 1 << (additional - 24);
			headerLength = 1 + length;
			if (array.length < headerLength) {
				throw new IllegalArgumentException("Truncated array header");
			}
			count = 0;
			for (int i = 1; i < headerLength; i++) {
				count = (count << 8) | (array[i] & 0xFF);
			}
		} else {
			throw new IllegalArgumentException("Unexpected additional information " + additional);
		}

		writeHeader(out, count + 1, additional);
		out.write(array, headerLength, array.length - headerLength);
		out.write(item, 0, item.length);
		return out.toByteArray();
	}
}
