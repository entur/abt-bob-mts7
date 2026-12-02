package no.entur.abt.bob.mts7.test.mtb;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.List;

import com.fasterxml.jackson.databind.ObjectMapper;

import no.entur.abt.bob.mts7.utils.ByteArrayHexStringConverter;
import java.util.Collections;

import org.junit.jupiter.api.function.Executable;

import no.entur.abt.bob.api.pm.model.MtbJwkPublic;
import no.entur.abt.bob.api.pm.model.ParticipantMetadata;
import no.entur.abt.bob.mts7.api.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.ReaderMts7Exception;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;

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
		exchanges.add(Mts7ApduExchangesFactory.SELECT_BOB_COMMAND, selectApplicationResponseApdu(c));
		if (c.applicationRelatedDataResponse != null) {
			// before the MTB, as the reader sends it
			exchanges.add(Mts7ApduExchangesFactory.GET_APPLICATION_RELATED_DATA_COMMAND, c.applicationRelatedDataResponseApdu());
		}
		exchanges.add(Mts7ApduExchangesFactory.GET_NEXT_DATA_COMMAND, c.getDataResponseApdu());

		byte[] challenge = challengeBytes();
		byte[] prefix = Mts7ApduExchangesFactory.INTERNAL_AUTHENTICATE_COMMAND_PREFIX;
		byte[] postfix = Mts7ApduExchangesFactory.INTERNAL_AUTHENTICATE_COMMAND_POSTFIX;
		byte[] internalAuthenticate = new byte[prefix.length + challenge.length + postfix.length];
		System.arraycopy(prefix, 0, internalAuthenticate, 0, prefix.length);
		System.arraycopy(challenge, 0, internalAuthenticate, prefix.length, challenge.length);
		System.arraycopy(postfix, 0, internalAuthenticate, prefix.length + challenge.length, postfix.length);
		exchanges.add(internalAuthenticate, internalAuthenticateResponseApdu());

		return exchanges;
	}

	/**
	 * The card of a case is not verified, as the case expects: with the exception which it names, which is a problem on the card side or with the reader,
	 * and never with the verifier.
	 *
	 * @param expected     the simple name of the class of the exception, as {@linkplain Case#trustChain} or {@linkplain Case#keyPair}
	 * @param verification verifies the card of the case
	 */

	public static void assertNotVerified(String expected, Executable verification) {
		Throwable e = assertThrows(Throwable.class, verification);

		assertEquals(expected, e.getClass().getSimpleName(), e.getMessage());
		assertTrue(e instanceof InvalidCardMts7Exception || e instanceof ReaderMts7Exception, e.getClass().getName());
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
