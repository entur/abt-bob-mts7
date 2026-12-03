package no.entur.abt.bob.mts7.test.mtb;

import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.List;

import com.fasterxml.jackson.databind.ObjectMapper;

import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;
import no.entur.abt.bob.mts7.test.apdu.Mts7Commands;
import java.util.Collections;

import no.entur.abt.bob.api.pm.model.MtbJwkPublic;
import no.entur.abt.bob.api.pm.model.ParticipantMetadata;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;

/**
 * Deliberately invalid Mobile Ticket Bundles (GET DATA responses), mostly with a field missing from the Issuer Signature Protected Header, and deliberately
 * invalid select application responses (with the valid bundle), with the expected outcome of verifying them. Shared by the tests of the card factories and of
 * the processors.
 * <p>
 * All bundles are signed by the {@linkplain #issuer} (where there is a signature), and the {@linkplain #internalAuthenticateResponse} is from the private key
 * of the token public key, so each case differs from a valid card only as described.
 */

public class InvalidMobileTicketBundles {

	public static final String RESOURCE = "/mts7/invalid-mobile-ticket-bundles.json";

	/**
	 * The expected outcome of a card which passes the verification.
	 */

	public static final String VERIFIED = "VERIFIED";

	// what a reader selects: the 6 bytes of the RID and the application (MTS7 section 4.1.1)
	private static final byte[] SELECTED_APPLICATION_IDENTIFIER = ByteArrayHexStringConverter.hexStringToByteArray("A00000078101");

	// select application with Le, as the reader sends it, so that the card can return its File Management Data
	private static final byte[] SELECT_BOB_COMMAND = Mts7Commands.newSelectBuilder(SELECTED_APPLICATION_IDENTIFIER)
			.withNe(256)
			.build()
			.getBytes();

	private static final byte[] GET_APPLICATION_RELATED_DATA_COMMAND = Mts7Commands.newGetDataBuilder(0x6E)
			.withNe(256)
			.build()
			.getBytes();

	private static final byte[] GET_NEXT_DATA_COMMAND = Mts7Commands.newGetNextDataBuilder(0x7F21)
			.withNe(65536)
			.build()
			.getBytes();

	/**
	 * The issuer key (as in the participant metadata) which signed the bundles.
	 */

	public static class Issuer {
		public long pid;
		public String kid;
		public String kty;
		public String crv;
		public String x;
		public String y;

		/**
		 * @return the issuer as a participant with its public key, as in the participant metadata, for the issuer keys of a verifier
		 */

		public ParticipantMetadata toParticipantMetadata() {
			MtbJwkPublic key = new MtbJwkPublic().kty(kty).kid(kid).crv(crv).x(x).y(y);

			return new ParticipantMetadata().pid(pid).organisationName("Test issuer").mtbPublicKeys(Collections.singletonList(key));
		}
	}

	public static class Case {
		public String name;
		public String description;

		/**
		 * Expected outcome of verifying the trust chain and the key pair: {@linkplain InvalidMobileTicketBundles#VERIFIED}, or the simple name of the class of
		 * the exception.
		 */
		public String trustChain;

		/**
		 * Expected outcome of verifying the key pair only: {@linkplain InvalidMobileTicketBundles#VERIFIED}, or the simple name of the class of the exception.
		 */
		public String keyPair;

		/**
		 * @return whether the card is expected to be verified, with its trust chain
		 */

		public boolean isTrustChainVerified() {
			return VERIFIED.equals(trustChain);
		}

		/**
		 * @return whether the key pair of the card is expected to be verified, by a verifier which does not check the trust chain
		 */

		public boolean isKeyPairVerified() {
			return VERIFIED.equals(keyPair);
		}

		/**
		 * The GET DATA response, in hex, with the status word.
		 */
		public String getDataResponse;

		/**
		 * The select application response, in hex, with the status word, or null for the one which all cases share.
		 */
		public String selectApplicationResponse;

		/**
		 * The response to GET DATA of the application-related data (6E), in hex, with the status word, or null if none.
		 */

		public String applicationRelatedDataResponse;

		public byte[] applicationRelatedDataResponseApdu() {
			return applicationRelatedDataResponse == null ? null : hex(applicationRelatedDataResponse);
		}

		public byte[] getDataResponseApdu() {
			return hex(getDataResponse);
		}

		@Override
		public String toString() {
			return name;
		}
	}

	public String description;
	public Issuer issuer;
	public String selectApplicationResponse;
	public String challenge;
	public String internalAuthenticateResponse;
	public List<Case> cases;

	public static InvalidMobileTicketBundles load() throws IOException {
		try (InputStream in = InvalidMobileTicketBundles.class.getResourceAsStream(RESOURCE)) {
			return new ObjectMapper().readValue(in, InvalidMobileTicketBundles.class);
		}
	}

	/**
	 * @param name the name of a case
	 * @return the case
	 */

	public Case getCase(String name) {
		for (Case c : cases) {
			if (c.name.equals(name)) {
				return c;
			}
		}
		throw new IllegalArgumentException(name);
	}

	/**
	 * The exchanges of a case, as a reader which read the card would have recorded them: select application, GET DATA of the application-related data if
	 * the case has a response to it, GET NEXT DATA of the MTB, and INTERNAL AUTHENTICATE with the challenge.
	 *
	 * @param c case
	 * @return the commands and the responses
	 */

	public Mts7ApduExchanges exchanges(Case c) {
		Mts7ApduExchanges exchanges = new Mts7ApduExchanges();
		exchanges.add(SELECT_BOB_COMMAND, selectApplicationResponseApdu(c));
		if (c.applicationRelatedDataResponse != null) {
			// before the MTB, as the reader sends it
			exchanges.add(GET_APPLICATION_RELATED_DATA_COMMAND, c.applicationRelatedDataResponseApdu());
		}
		exchanges.add(GET_NEXT_DATA_COMMAND, c.getDataResponseApdu());

		byte[] internalAuthenticate = Mts7Commands.newInternalAuthenticateBuilder(challengeBytes())
				.withNe(256)
				.build()
				.getBytes();
		exchanges.add(internalAuthenticate, internalAuthenticateResponseApdu());

		return exchanges;
	}

	public byte[] selectApplicationResponseApdu() {
		return hex(selectApplicationResponse);
	}

	/**
	 * @param c case
	 * @return the select application response of the case, or the one which all cases share
	 */

	public byte[] selectApplicationResponseApdu(Case c) {
		return c.selectApplicationResponse != null ? hex(c.selectApplicationResponse) : selectApplicationResponseApdu();
	}

	public byte[] challengeBytes() {
		return hex(challenge);
	}

	public byte[] internalAuthenticateResponseApdu() {
		return hex(internalAuthenticateResponse);
	}

	public static byte[] withoutStatusWord(byte[] responseApdu) {
		return Arrays.copyOf(responseApdu, responseApdu.length - 2);
	}

	private static byte[] hex(String hex) {
		return ByteArrayHexStringConverter.hexStringToByteArray(hex);
	}

}
