package no.entur.abt.bob.mts7.example;

import java.security.SecureRandom;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Supplier;

import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.core.VerifyMts7CardFactory;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.reader.InFlightMts7Card;
import no.entur.abt.bob.mts7.reader.InFlightMts7CardFactory;
import no.entur.abt.bob.mts7.reader.processor.VerifyTrustChainMts7ProcessorFactory;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.test.emulator.ReadBothWaysAssert;

/**
 * For the tests: reads and verifies emulated cards in both of the ways which the library offers, with the trust chain: on the backend, where everything is read first and
 * then verified, and on the device, where the card is verified while it is read. Each read has a challenge which is random.
 *
 * <pre>
 * EmulatedMts7CardVerifier verifier = new EmulatedMts7CardVerifier(keys);
 *
 * verifier.assertThatCard(() -&gt; EmulatedMts7Card.newBuilder(issuer)
 * 		.withInternalAuthenticate(authenticate -&gt; authenticate.cloned())
 * 		.build())
 * 		.blamesTheCardWith(KeyPairInvalidCardMts7Exception.class);
 * </pre>
 *
 * The processors of the device run on threads of the verifier, which are stopped by {@linkplain #close()}. The tests of the reader module have the same
 * class, with more.
 */

public class EmulatedMts7CardVerifier implements AutoCloseable {

	private final ParticipantPublicKeys keys;
	private final ExecutorService executor;

	/**
	 * @param keys the issuer keys of the verifier
	 */

	public EmulatedMts7CardVerifier(ParticipantPublicKeys keys) {
		this.keys = keys;
		this.executor = Executors.newCachedThreadPool(runnable -> {
			Thread thread = new Thread(runnable, "mts7-processor");
			// not keeping the JVM alive if a test goes wrong
			thread.setDaemon(true);
			return thread;
		});
	}

	/**
	 * Assertions on a card which is read and verified on the backend and on the device. A card is read once, so the card is created for each.
	 *
	 * @param card creates the card
	 * @return the assertions
	 */

	public ReadBothWaysAssert assertThatCard(Supplier<EmulatedMts7Card> card) {
		return new ReadBothWaysAssert(card, this::verifyOnBackend, this::verifyOnDevice);
	}

	/**
	 * Read everything of a card, as a reader does, then verify it, as a backend does.
	 *
	 * @param card the card
	 * @return the verified card
	 * @throws Exception if the card could not be read, or is not verified
	 */

	public Mts7Card verifyOnBackend(EmulatedMts7Card card) throws Exception {
		return new VerifyMts7CardFactory(keys).create(card.read());
	}

	/**
	 * Verify a card while it is read, as a device does.
	 *
	 * @param card the card
	 * @return the verified card
	 * @throws Exception if the card could not be read, or is not verified. A problem with the verifier is the cause of an
	 *                   {@linkplain ExecutionException}, and is thrown without it.
	 */

	public Mts7Card verifyOnDevice(EmulatedMts7Card card) throws Exception {
		InFlightMts7CardFactory factory = new InFlightMts7CardFactory(new VerifyTrustChainMts7ProcessorFactory(keys, executor), new SecureRandom());
		try {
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
		}
	}

	/**
	 * Stop the threads of the processors.
	 */

	@Override
	public void close() {
		executor.shutdownNow();
	}
}
