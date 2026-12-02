package no.entur.abt.bob.mts7.test.emulator;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

import com.fasterxml.jackson.dataformat.cbor.CBORGenerator;

import no.entur.abt.bob.mts7.mtb.IssuerSignatureProtectedHeader;
import no.entur.abt.bob.mts7.mtb.MobileTicketBundleWriter;
import no.entur.abt.bob.mts7.mtb.TokenPublicKey;

/**
 * Writes a Mobile Ticket Bundle as it is given, also when its Issuer Signature Protected Header is not as MTS1 specifies it, which
 * {@linkplain MobileTicketBundleWriter} does not: for the certificate of a card which is not as specified, but which the issuer has signed all the same.
 */

class UncheckedMobileTicketBundleWriter extends MobileTicketBundleWriter {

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
			generator.writeStartObject(header, size);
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
	 * Encode the MTB Container: a map with the major version (v), if there is one, and the Issuer Signed Ticket Bundle (p), which is an array of the
	 * elements, each as a byte string.
	 *
	 * @param majorVersion                the major version, or null for a container without one
	 * @param elements                    the CBOR encoded elements: the signed elements, and the issuer signature
	 * @param longerElementLengthEncoding whether the second element (the Ticket Bundle) gets a longer length encoding than it needs: a length in a byte
	 *                                    of its own, although it fits in the first byte. That is valid CBOR for the same content.
	 * @return the CBOR encoded MTB
	 */

	byte[] writeContainer(String majorVersion, byte[][] elements, boolean longerElementLengthEncoding) {
		if (elements.length > 23) {
			throw new IllegalArgumentException("Expected at most 23 elements");
		}
		ByteArrayOutputStream p = new ByteArrayOutputStream();
		// an array, with its length in the first byte
		p.write(0x80 | elements.length);
		for (int i = 0; i < elements.length; i++) {
			writeByteString(p, elements[i], longerElementLengthEncoding && i == 1);
		}
		byte[] array = p.toByteArray();

		return encode(generator -> {
			generator.writeStartObject(elements, majorVersion != null ? 2 : 1);
			if (majorVersion != null) {
				// a byte string with the CBOR encoded text
				byte[] text = majorVersion.getBytes(StandardCharsets.UTF_8);
				ByteArrayOutputStream v = new ByteArrayOutputStream();
				v.write(0x60 | text.length);
				v.write(text, 0, text.length);

				generator.writeFieldName("v");
				generator.writeBinary(v.toByteArray());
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
		generator.writeStartObject(tpk, count);
		for (int i = 0; i < names.length; i++) {
			if (values[i] != null) {
				generator.writeFieldName(names[i]);
				generator.writeString(values[i]);
			}
		}
		generator.writeEndObject();
	}
}
