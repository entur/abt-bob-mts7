package no.entur.abt.bob.mts7.core;

import static no.entur.abt.bob.mts7.emulator.assertions.Mts7CardAssertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.Mts7Exception;
import no.entur.abt.bob.mts7.api.exception.UnableToSelectApplicationException;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;

/**
 * A card which selects the application (61xx), but then does not return the rest of the response: a card which the reader reads on is to be verified.
 */

public class Mts7ApduPayloadsFactoryReaderAgreementTest {

	private static final int WRONG_LENGTH = 0x6700;
	// asks for an Le of 5
	private static final int WRONG_LE = 0x6C05;
	private static final int NOT_SATISFIED = 0x6985;

	private EmulatedMts7CardIssuer issuer;
	private VerifyMts7CardFactory verifier;

	@BeforeEach
	public void createIssuer() throws Exception {
		issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		verifier = new VerifyMts7CardFactory(ParticipantPublicKeys.newBuilder()
				.withParticipant(issuer.toParticipantMetadata())
				.build(), RevokedCards.notChecked());
	}

	@Test
	public void testRejectedLengthIsReadOnAndVerified() throws Exception {
		assertThat(verifier.create(read(WRONG_LENGTH))).isVerified();
	}

	@Test
	public void testRejectedLeWhichTheCardAskedForIsReadOnAndVerified() throws Exception {
		assertThat(verifier.create(read(WRONG_LE, WRONG_LENGTH))).isVerified();
	}

	@Test
	public void testOtherFailuresAreNotReadOn() {
		assertThrows(UnableToSelectApplicationException.class, () -> read(WRONG_LE, WRONG_LE));
		assertThrows(UnableToSelectApplicationException.class, () -> read(WRONG_LE, NOT_SATISFIED));
		assertThrows(UnableToSelectApplicationException.class, () -> read(NOT_SATISFIED));
	}

	private Mts7ApduExchanges read(int... getResponseStatusWords) throws IOException, Mts7Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		int[] count = new int[1];
		Mts7Exchange exchange = command -> {
			byte[] response = card.transceive(command);
			int ins = command[1] & 0xFF;
			if (ins == 0xA4) {
				return statusWord(0x6105);
			}
			if (ins == 0xC0 && count[0] < getResponseStatusWords.length) {
				return statusWord(getResponseStatusWords[count[0]++]);
			}
			return response;
		};
		return new Mts7ApduExchangesFactory().createCard(exchange, null);
	}

	private static byte[] statusWord(int statusWord) {
		return new byte[] { (byte) (statusWord >> 8), (byte) statusWord };
	}

}
