package no.entur.abt.bob.mts7.emulator;

import java.io.ByteArrayOutputStream;
import java.io.IOException;

import com.fasterxml.jackson.dataformat.cbor.CBORGenerator;

import no.entur.abt.bob.mts7.mtb.CborArrayLengthEncoding;
import no.entur.abt.bob.mts7.mtb.IssuerSignatureProtectedHeader;
import no.entur.abt.bob.mts7.mtb.MobileTicketBundleWriter;
import no.entur.abt.bob.mts7.mtb.TokenPublicKey;

/**
 * Writes a Mobile Ticket Bundle as it is given, also when its Issuer Signature Protected Header is not as MTS1 specifies it, which
 * {@linkplain MobileTicketBundleWriter} does not: for the certificate of a card which is not as specified, but which the issuer has signed all the same.
 * <p>
 * The maps of the header and of its token public key have a definite length, or indefinite length (a break after the last entry), as a card of Fidesmo has
 * them. Either is valid CBOR, and the issuer signs the header as it is encoded.
 */

class UncheckedMobileTicketBundleWriter extends MobileTicketBundleWriter {

	// an empty map of indefinite length: no entries, and a break
	private static final byte[] EMPTY_INDEFINITE_LENGTH_MAP = { (byte) 0xBF, (byte) 0xFF };

	private final boolean indefiniteLengthMaps;

	UncheckedMobileTicketBundleWriter() {
		this(false);
	}

	/**
	 * @param indefiniteLengthMaps whether the maps of the header and of its token public key have indefinite length
	 */

	UncheckedMobileTicketBundleWriter(boolean indefiniteLengthMaps) {
		this.indefiniteLengthMaps = indefiniteLengthMaps;
	}

	/**
	 * @return an empty Ticket Bundle, for an ID MTB: an empty map, of indefinite length if the maps of this writer are
	 */

	byte[] writeEmptyTicketBundle() {
		return indefiniteLengthMaps ? EMPTY_INDEFINITE_LENGTH_MAP.clone() : MobileTicketBundleWriter.emptyTicketBundle();
	}

	@Override
	protected void validate(IssuerSignatureProtectedHeader header) {
		// whatever it is
	}

	@Override
	protected void validate(TokenPublicKey tpk) {
		// whatever it is
	}

	@Override
	public byte[] writeIssuerSignatureProtectedHeader(IssuerSignatureProtectedHeader header) {
		// the parameters which are set, in the order of the writer, also when one which MTS1 requires is missing
		String[] names = { "alg", "iid", "kid", "miv", "exp", "nbf", "dsp", "dsi" };
		String[] values = { header.getAlg(), header.getIid(), header.getKid(), header.getMiv(), header.getExp(), header.getNbf(), header.getDsp(),
				header.getDsi() };

		TokenPublicKey tpk = header.getTpk();
		int count = tpk != null ? 1 : 0;
		for (String value : values) {
			if (value != null) {
				count++;
			}
		}
		int size = count;

		return encode(generator -> {
			writeStartObject(generator, header, size);
			for (int i = 0; i < names.length; i++) {
				if (values[i] != null) {
					generator.writeFieldName(names[i]);
					generator.writeString(values[i]);
				}
			}
			if (tpk != null) {
				generator.writeFieldName("tpk");
				writeTokenPublicKey(generator, tpk);
			}
			generator.writeEndObject();
		});
	}

	/**
	 * Encode a CBOR array of byte strings, by hand: the Issuer Signed Ticket Bundle (p), or what the issuer signs, which is the same array without the
	 * issuer signature. It is not written with the library, so that what the emulated card has is not what the library would have written, but what MTS1
	 * says.
	 *
	 * @param elements            the content of the byte strings
	 * @param arrayLengthEncoding how the length of the array is encoded (MTS1 section 2.3)
	 * @param longerLengthElement the index of an element which gets a longer length encoding than it needs (a length in a byte of its own, although it
	 *                            fits in the first byte), which is valid CBOR for the same content, or -1 for none
	 * @return the encoded array
	 */

	static byte[] writeArray(byte[][] elements, CborArrayLengthEncoding arrayLengthEncoding, int longerLengthElement) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		switch (arrayLengthEncoding) {
		case ONE_BYTE:
			if (elements.length > 23) {
				throw new IllegalArgumentException("Expected at most 23 elements");
			}
			out.write(0x80 | elements.length);
			break;
		case TWO_BYTES:
			out.write(0x98);
			out.write(elements.length);
			break;
		case THREE_BYTES:
			out.write(0x99);
			out.write(elements.length >>> 8);
			out.write(elements.length);
			break;
		case INDEFINITE_LENGTH:
			out.write(0x9F);
			break;
		default:
			throw new IllegalArgumentException(arrayLengthEncoding.name());
		}
		for (int i = 0; i < elements.length; i++) {
			writeByteString(out, elements[i], i == longerLengthElement);
		}
		if (arrayLengthEncoding == CborArrayLengthEncoding.INDEFINITE_LENGTH) {
			// break
			out.write(0xFF);
		}
		return out.toByteArray();
	}

	/**
	 * Encode the MTB Container: a map with the major version (v), if there is one, and the Issuer Signed Ticket Bundle (p).
	 *
	 * @param majorVersion the major version, or null for a container without one
	 * @param array        the encoded Issuer Signed Ticket Bundle
	 * @return the CBOR encoded MTB
	 */

	byte[] writeContainer(String majorVersion, byte[] array) {
		return encode(generator -> {
			generator.writeStartObject(array, majorVersion != null ? 2 : 1);
			if (majorVersion != null) {
				// a byte string with the CBOR encoded text, of any length
				byte[] text = encode(version -> version.writeString(majorVersion));

				generator.writeFieldName("v");
				generator.writeBinary(text);
			}
			generator.writeFieldName("p");
			generator.writeBinary(array);
			generator.writeEndObject();
		});
	}

	private static void writeByteString(ByteArrayOutputStream out, byte[] value, boolean longerLengthEncoding) {
		if (value.length < 24 && !longerLengthEncoding) {
			out.write(0x40 | value.length);
		} else if (value.length < 256) {
			out.write(0x58);
			out.write(value.length);
		} else {
			out.write(0x59);
			out.write(value.length >>> 8);
			out.write(value.length);
		}
		out.write(value, 0, value.length);
	}

	@Override
	protected void writeTokenPublicKey(CBORGenerator generator, TokenPublicKey tpk) throws IOException {
		// the parameters which are set, whatever the key type is
		String[] names = { "kty", "crv", "x", "y", "n", "e" };
		String[] values = { tpk.getKty(), tpk.getCrv(), tpk.getX(), tpk.getY(), tpk.getN(), tpk.getE() };

		int count = 0;
		for (String value : values) {
			if (value != null) {
				count++;
			}
		}
		writeStartObject(generator, tpk, count);
		for (int i = 0; i < names.length; i++) {
			if (values[i] != null) {
				generator.writeFieldName(names[i]);
				generator.writeString(values[i]);
			}
		}
		generator.writeEndObject();
	}

	private void writeStartObject(CBORGenerator generator, Object value, int size) throws IOException {
		if (indefiniteLengthMaps) {
			// the end of the map writes the break
			generator.writeStartObject(value);
		} else {
			generator.writeStartObject(value, size);
		}
	}
}
