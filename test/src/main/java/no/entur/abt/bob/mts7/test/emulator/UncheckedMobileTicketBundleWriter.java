package no.entur.abt.bob.mts7.test.emulator;

import java.io.IOException;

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
