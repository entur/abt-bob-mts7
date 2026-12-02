package no.entur.abt.bob.mts7.example;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Supplier;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;

import no.entur.abt.bob.mts7.api.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.Mts7ApduPayloads;
import no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory;
import no.entur.abt.bob.mts7.core.Mts7Card;
import no.entur.abt.bob.mts7.core.VerifyMts7CardFactory;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.reader.InFlightMts7Card;
import no.entur.abt.bob.mts7.reader.InFlightMts7CardFactory;
import no.entur.abt.bob.mts7.reader.processor.VerifyTrustChainMts7ProcessorFactory;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.test.emulator.Mts7CardResources;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7CardIssuer;

/**
 * For the tests of cards which sabotage the reading, or which are forged or cloned: an issuer whose key the verifier has, and reading a card in both of the
 * ways which the library offers. On the backend, everything is read first and then verified. On the device, the card is verified while it is read.
 * <p>
 * The cards are {@linkplain EmulatedMts7Card}s, which need no card reader, so the tests are run by the build. The README lists the cases.
 */

public abstract class AbstractSabotagedCardTest {

	/** A read: the reader gives up after 256 GET RESPONSE commands. */
	private static final int MAXIMUM_COMMANDS = 300;

	protected static EmulatedMts7CardIssuer issuer;
	protected static ParticipantPublicKeys keys;
	private static ExecutorService executor;

	@BeforeAll
	public static void setUp() throws Exception {
		issuer = EmulatedMts7CardIssuer.ec(10, "10:1");

		// the key of the issuer, as from the participant metadata
		keys = ParticipantPublicKeys.newBuilder().withParticipant(issuer.toParticipantMetadata()).build();

		executor = Executors.newCachedThreadPool(runnable -> {
			Thread thread = new Thread(runnable, "mts7-processor");
			thread.setDaemon(true);
			return thread;
		});
	}

	@AfterAll
	public static void tearDown() {
		if (executor != null) {
			executor.shutdownNow();
		}
	}

	// A card is built in two steps: first its resources (its key pair, its certificate, and so on), then the card, where a consumer chooses what the
	// card does for each command.

	/**
	 * @return the resources of a card, with a certificate which is issued by the issuer, for adding what is wrong with it
	 */

	protected static Mts7CardResources.Builder resources() {
		return Mts7CardResources.newBuilder(issuer);
	}

	/**
	 * @return a card with the resources of a valid card, for choosing how it sabotages the reading
	 */

	protected static EmulatedMts7Card.Builder card() {
		return EmulatedMts7Card.newBuilder(resources().build());
	}

	/**
	 * @return a card with these resources, which answers every command as a valid card does
	 */

	protected static EmulatedMts7Card card(Mts7CardResources.Builder resources) {
		return EmulatedMts7Card.newBuilder(resources.build()).build();
	}

	/**
	 * Read everything, then verify it.
	 */

	protected static Mts7Card readOnBackend(EmulatedMts7Card card) throws Exception {
		try {
			// what a device sends to the backend
			Mts7ApduExchanges exchanges = card.read();
			Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(exchanges);

			return new VerifyMts7CardFactory(keys).create(payloads);
		} finally {
			assertReaderStopped(card);
		}
	}

	/**
	 * Verify while reading. A problem with the verifier is the cause of an {@linkplain ExecutionException}, and is thrown without it.
	 */

	protected static Mts7Card readOnDevice(EmulatedMts7Card card) throws Exception {
		try {
			InFlightMts7CardFactory factory = new InFlightMts7CardFactory(new VerifyTrustChainMts7ProcessorFactory(keys, executor), new SecureRandom());
			InFlightMts7Card inFlight = factory.create(card, null);
			try {
				return inFlight.getMts7Card(5000);
			} finally {
				inFlight.close();
			}
		} catch (ExecutionException e) {
			if (e.getCause() instanceof Exception) {
				throw (Exception) e.getCause();
			}
			throw e;
		} finally {
			assertReaderStopped(card);
		}
	}

	// whatever the card answers, the reader stops asking
	private static void assertReaderStopped(EmulatedMts7Card card) {
		assertTrue(card.getCommands().size() <= MAXIMUM_COMMANDS, card.getCommands().size() + " commands");
	}

	protected static void assertVerified(Mts7Card card) {
		assertTrue(card.isVerifiedPrivateKeyPresent());
		assertTrue(card.isVerifiedTrustChain());
	}

	/**
	 * The card is verified, on the backend and on the device.
	 *
	 * @param card creates the card, as a new card is read in each way
	 */

	protected static void assertVerified(Supplier<EmulatedMts7Card> card) throws Exception {
		assertVerified(readOnBackend(card.get()));
		assertVerified(readOnDevice(card.get()));
	}

	/**
	 * The card is to blame, on the backend and on the device, with exactly this exception.
	 *
	 * @param expected the problem on the card side
	 * @param card     creates the card, as a new card is read in each way
	 */

	protected static void assertInvalidCard(Class<? extends InvalidCardMts7Exception> expected, Supplier<EmulatedMts7Card> card) {
		assertInvalidCard(expected, () -> readOnBackend(card.get()));
		assertInvalidCard(expected, () -> readOnDevice(card.get()));
	}

	/**
	 * The card is to blame, with exactly this exception.
	 *
	 * @return the exception
	 */

	protected static InvalidCardMts7Exception assertInvalidCard(Class<? extends InvalidCardMts7Exception> expected, Read read) {
		Exception e = assertThrows(Exception.class, read::read);

		assertEquals(expected, e.getClass(), e.toString());
		return assertInstanceOf(InvalidCardMts7Exception.class, e);
	}

	/**
	 * The card stops responding, on the backend and on the device: the reader cannot tell it from a card which was taken away, so nobody is to blame.
	 *
	 * @param card creates the card, as a new card is read in each way
	 */

	protected static void assertLost(Supplier<EmulatedMts7Card> card) {
		assertLost(() -> readOnBackend(card.get()));
		assertLost(() -> readOnDevice(card.get()));
	}

	protected static void assertLost(Read read) {
		Exception e = assertThrows(Exception.class, read::read);

		assertLost(e);
	}

	protected static void assertLost(Throwable e) {
		assertEquals(IOException.class, e.getClass(), e.toString());
		assertEquals(EmulatedMts7Card.LOST_MESSAGE, e.getMessage());
	}

	@FunctionalInterface
	protected interface Read {
		Mts7Card read() throws Exception;
	}
}
