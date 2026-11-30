package no.entur.abt.bob.mts7.mtb;

import java.io.ByteArrayOutputStream;

/**
 * How a CBOR array (major type 4) encodes its length, i.e. the number of elements: in the initial byte, in 1, 2, 4 or 8 bytes after it, or not at all
 * (indefinite length).
 * <p>
 * MTS1 (section 2.3) calls this the representation of the array. It recommends the one-byte representation for the Issuer Signed Ticket Bundle, but allows the
 * others, as long as the issuer uses the same representation when signing (the array without the signature) as when assembling the bundle (the array with the
 * signature).
 */

public enum CborArrayLengthEncoding {

	/**
	 * The number of elements in the initial byte, for up to 23 elements. Recommended by MTS1.
	 */

	ONE_BYTE(-1, 23),

	/**
	 * The number of elements in one byte after the initial byte.
	 */

	TWO_BYTES(24, 0xFFL),

	/**
	 * The number of elements in two bytes after the initial byte.
	 */

	THREE_BYTES(25, 0xFFFFL),

	/**
	 * The number of elements in four bytes after the initial byte.
	 */

	FIVE_BYTES(26, 0xFFFFFFFFL),

	/**
	 * The number of elements in eight bytes after the initial byte.
	 */

	NINE_BYTES(27, Long.MAX_VALUE),

	/**
	 * Indefinite length: no number of elements, but a break after the last element.
	 */

	INDEFINITE_LENGTH(31, Long.MAX_VALUE);

	private static final int MAJOR_TYPE_ARRAY = 4;
	private static final int ARRAY = MAJOR_TYPE_ARRAY << 5;

	static final int BREAK = 0xFF;

	// the additional information of the initial byte, or -1 if it is the number of elements
	private final int additionalInformation;
	private final long maximumCount;

	CborArrayLengthEncoding(int additionalInformation, long maximumCount) {
		this.additionalInformation = additionalInformation;
		this.maximumCount = maximumCount;
	}

	/**
	 * @param initialByte the initial byte of an encoded data item
	 * @return the length encoding of the array, or null if the data item is not an array
	 */

	public static CborArrayLengthEncoding of(int initialByte) {
		if (((initialByte & 0xFF) >> 5) != MAJOR_TYPE_ARRAY) {
			return null;
		}
		int additional = initialByte & 0x1F;
		if (additional < 24) {
			return ONE_BYTE;
		}
		for (CborArrayLengthEncoding encoding : values()) {
			if (encoding.additionalInformation == additional) {
				return encoding;
			}
		}
		// reserved
		return null;
	}

	/**
	 * @param count the number of elements
	 * @return the shortest definite length encoding which can hold the number of elements
	 */

	public static CborArrayLengthEncoding shortest(long count) {
		for (CborArrayLengthEncoding encoding : values()) {
			if (encoding.canHold(count)) {
				return encoding;
			}
		}
		throw new IllegalArgumentException("Unexpected number of elements " + count);
	}

	/**
	 * @param count the number of elements
	 * @return true if an array with this length encoding can have the number of elements
	 */

	public boolean canHold(long count) {
		return count >= 0 && count <= maximumCount;
	}

	public boolean isIndefiniteLength() {
		return this == INDEFINITE_LENGTH;
	}

	/**
	 * Write the header of an array with this length encoding. An array of indefinite length must be ended with a {@linkplain #BREAK}.
	 *
	 * @param out   the output
	 * @param count the number of elements
	 */

	void writeHeader(ByteArrayOutputStream out, long count) {
		if (!canHold(count)) {
			throw new IllegalArgumentException("An array with the " + this + " length encoding cannot have " + count + " elements");
		}
		if (this == ONE_BYTE) {
			out.write(ARRAY | (int) count);
			return;
		}
		out.write(ARRAY | additionalInformation);
		if (this == INDEFINITE_LENGTH) {
			return;
		}
		int length = 1 << (additionalInformation - 24);
		for (int i = length - 1; i >= 0; i--) {
			out.write((int) (count >>> (8 * i)) & 0xFF);
		}
	}
}
