package no.entur.abt.bob.mts7.emulator;

import static no.entur.abt.bob.mts7.emulator.assertions.EmulatedMts7CardAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.KeyPair;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.test.apdu.Mts7Commands;

/**
 * What the card keeps track of from one command to the next, as a real card does: whether its application is selected, and whether its MTB has been
 * returned. And what a test is told when it asks for something which did not happen.
 */

public class EmulatedMts7CardStateTest {

	private static final byte[] APPLICATION = { (byte) 0xA0, 0x00, 0x00, 0x07, (byte) 0x81, 0x01 };

	// the payment system environment of a contactless payment card (2PAY.SYS.DDF01)
	private static final byte[] ANOTHER_APPLICATION = "2PAY.SYS.DDF01".getBytes();

	private static final byte[] SUCCESS = { (byte) 0x90, 0x00 };
	private static final byte[] CONDITIONS_OF_USE_NOT_SATISFIED = { 0x69, (byte) 0x85 };
	private static final byte[] FILE_NOT_FOUND = { 0x6A, (byte) 0x82 };
	private static final byte[] REFERENCED_DATA_NOT_FOUND = { 0x6A, (byte) 0x88 };

	private static EmulatedMts7CardIssuer issuer;
	private static KeyPair rsaCardKeyPair;

	@BeforeAll
	public static void createIssuer() throws Exception {
		issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		rsaCardKeyPair = EmulatedMts7CardIssuer.generateRsaKeyPair();
	}

	// select

	@Test
	public void testSelectOfTheApplication() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		byte[] response = card.transceive(Mts7Commands.newSelectBuilder(APPLICATION).build().getBytes());

		assertThat(response).endsWith(SUCCESS);
		assertThat(response.length).isGreaterThan(SUCCESS.length);
	}

	@Test
	public void testSelectOfAnotherApplication() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		byte[] response = card.transceive(Mts7Commands.newSelectBuilder(ANOTHER_APPLICATION).build().getBytes());

		assertThat(response).isEqualTo(FILE_NOT_FOUND);
	}

	@Test
	public void testSelectOfTheProviderWithoutTheApplication() throws Exception {
		// the registered application provider identifier only: it does not say which application
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		byte[] provider = { (byte) 0xA0, 0x00, 0x00, 0x07, (byte) 0x81 };

		byte[] response = card.transceive(Mts7Commands.newSelectBuilder(provider).build().getBytes());

		assertThat(response).isEqualTo(FILE_NOT_FOUND);
	}

	// commands of the application, which is not selected

	@Test
	public void testGetApplicationRelatedDataWithoutSelect() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		byte[] response = card.transceive(Mts7Commands.newGetDataBuilder(0x6E).build().getBytes());

		assertThat(response).isEqualTo(CONDITIONS_OF_USE_NOT_SATISFIED);
	}

	@Test
	public void testGetNextDataWithoutSelect() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		byte[] response = card.transceive(Mts7Commands.newGetNextDataBuilder(0x7F21).build().getBytes());

		assertThat(response).isEqualTo(CONDITIONS_OF_USE_NOT_SATISFIED);
	}

	@Test
	public void testInternalAuthenticateWithoutSelect() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		byte[] response = card.transceive(Mts7Commands.newInternalAuthenticateBuilder(new byte[32]).build().getBytes());

		assertThat(response).isEqualTo(CONDITIONS_OF_USE_NOT_SATISFIED);
		assertThat(card.getResources().getSignatureCounter()).isEqualTo(0);
	}

	@Test
	public void testGetNextDataAfterSelectOfAnotherApplication() throws Exception {
		// another application was selected after this one, so this one is no longer selected
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(Mts7Commands.newSelectBuilder(APPLICATION).build().getBytes());
		card.transceive(Mts7Commands.newSelectBuilder(ANOTHER_APPLICATION).build().getBytes());

		byte[] response = card.transceive(Mts7Commands.newGetNextDataBuilder(0x7F21).build().getBytes());

		assertThat(response).isEqualTo(CONDITIONS_OF_USE_NOT_SATISFIED);
	}

	// the card has one MTB

	@Test
	public void testGetNextDataAfterTheMobileTicketBundle() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(Mts7Commands.newSelectBuilder(APPLICATION).build().getBytes());
		byte[] first = card.transceive(Mts7Commands.newGetNextDataBuilder(0x7F21).withNe(65536).build().getBytes());

		byte[] second = card.transceive(Mts7Commands.newGetNextDataBuilder(0x7F21).withNe(65536).build().getBytes());

		assertThat(first).endsWith(SUCCESS);
		assertThat(second).isEqualTo(REFERENCED_DATA_NOT_FOUND);
	}

	@Test
	public void testGetNextDataAfterTheMobileTicketBundleInParts() throws Exception {
		// the MTB has been returned when the last part of it has
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withExtendedLength(false)
				.withMaximumResponseLength(200)
				.build();
		card.transceive(Mts7Commands.newSelectBuilder(APPLICATION).build().getBytes());
		byte[] part = card.transceive(Mts7Commands.newGetNextDataBuilder(0x7F21).withNe(256).build().getBytes());
		while (part[part.length - 2] == 0x61) {
			part = card.transceive(Mts7Commands.newGetResponseBuilder().withNe(256).build().getBytes());
		}

		byte[] next = card.transceive(Mts7Commands.newGetNextDataBuilder(0x7F21).withNe(256).build().getBytes());

		assertThat(part).endsWith(SUCCESS);
		assertThat(next).isEqualTo(REFERENCED_DATA_NOT_FOUND);
	}

	@Test
	public void testGetNextDataAfterTheMobileTicketBundleAndSelect() throws Exception {
		// select starts over, as when the card is read again
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(Mts7Commands.newSelectBuilder(APPLICATION).build().getBytes());
		byte[] first = card.transceive(Mts7Commands.newGetNextDataBuilder(0x7F21).withNe(65536).build().getBytes());
		card.transceive(Mts7Commands.newSelectBuilder(APPLICATION).build().getBytes());

		byte[] again = card.transceive(Mts7Commands.newGetNextDataBuilder(0x7F21).withNe(65536).build().getBytes());

		assertThat(again).isEqualTo(first);
	}

	@Test
	public void testGetDataAfterTheMobileTicketBundle() throws Exception {
		// GET DATA is of the first occurrence, whatever was returned before
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.transceive(Mts7Commands.newSelectBuilder(APPLICATION).build().getBytes());
		byte[] first = card.transceive(Mts7Commands.newGetNextDataBuilder(0x7F21).withNe(65536).build().getBytes());

		byte[] again = card.transceive(Mts7Commands.newGetDataBuilder(0x7F21).withNe(65536).build().getBytes());

		assertThat(again).isEqualTo(first);
	}

	@Test
	public void testCardIsReadTwice() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.read();

		card.read();

		assertThat(card).hasStoppedTheReaderIn(2);
	}

	// the challenge is the data of the command, however its length is encoded

	@Test
	public void testInternalAuthenticateWithExtendedLength() throws Exception {
		// an RSA signature without a digest is the same each time, so the same challenge gives the same signature
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withKeyPair(rsaCardKeyPair)
				.build();
		byte[] challenge = new byte[32];
		for (int i = 0; i < challenge.length; i++) {
			challenge[i] = (byte) (i + 1);
		}
		card.transceive(Mts7Commands.newSelectBuilder(APPLICATION).build().getBytes());
		byte[] shortLength = card.transceive(Mts7Commands.newInternalAuthenticateBuilder(challenge).withNe(256).build().getBytes());
		byte[] nothing = card.transceive(Mts7Commands.newInternalAuthenticateBuilder(new byte[0]).withNe(256).build().getBytes());

		byte[] extendedLength = card.transceive(Mts7Commands.newInternalAuthenticateBuilder(challenge).withNe(65536).build().getBytes());

		assertThat(extendedLength).endsWith(SUCCESS);
		assertThat(extendedLength).isEqualTo(shortLength);
		assertThat(extendedLength).isNotEqualTo(nothing);
	}

	// a test which asks for something which does not happen is told

	@Test
	public void testLostInTheMiddleOfMobileTicketBundleWhichIsReturnedAtOnce() throws Exception {
		// with extended length, the card returns its MTB in one response, so there is no GET RESPONSE to be lost at
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.lostInTheMiddle(2))
				.build();

		assertThatThrownBy(() -> card.read()).isInstanceOf(IllegalStateException.class);
	}

	@Test
	public void testLostInTheMiddleOfMobileTicketBundleWhichIsReturnedBeforeTheCardIsLost() throws Exception {
		// the MTB is returned in fewer GET RESPONSE commands than a hundred
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withExtendedLength(false)
				.withMaximumResponseLength(50)
				.withGetMobileTicketBundle(mtb -> mtb.lostInTheMiddle(100))
				.build();

		assertThatThrownBy(() -> card.read()).isInstanceOf(IllegalStateException.class);
	}

	@Test
	public void testLostInTheMiddleOfMobileTicketBundle() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withExtendedLength(false)
				.withMaximumResponseLength(50)
				.withGetMobileTicketBundle(mtb -> mtb.lostInTheMiddle(2))
				.build();

		assertThatThrownBy(() -> card.read()).hasMessageContaining(EmulatedMts7Card.LOST_MESSAGE);
	}

	@Test
	public void testCardWhichWasNotReadHasNotStoppedTheReader() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		assertThatThrownBy(() -> assertThat(card).hasStoppedTheReader()).isInstanceOf(AssertionError.class);
	}

	@Test
	public void testCardWhichWasReadHasStoppedTheReader() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.read();

		assertThat(card).hasStoppedTheReader();
	}

}
