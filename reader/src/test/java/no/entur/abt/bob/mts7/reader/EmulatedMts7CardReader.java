package no.entur.abt.bob.mts7.reader;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.Random;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;

import no.entur.abt.bob.mts7.core.Mts7ApduPayloads;
import no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory;
import no.entur.abt.bob.mts7.core.Mts7Card;
import no.entur.abt.bob.mts7.core.VerifyMts7CardFactory;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.reader.processor.Mts7Processor;
import no.entur.abt.bob.mts7.reader.processor.VerifyTrustChainMts7ProcessorFactory;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7CardIssuer;

/**
 * Reads an emulated card in the ways which the library offers, for the tests of the reader: on the backend, where everything is read first and then
 * verified, on the device, where the card is verified while it is read, and with a processor which is given what is read.
 */

public class EmulatedMts7CardReader {

	/**
	 * Read everything of a card, as a reader does, with a challenge which is random, then verify it with the trust chain, as a backend does.
	 *
	 * @param card the card
	 * @param keys the issuer keys of the verifier
	 * @return the verified card
	 * @throws Exception if the card could not be read, or is not verified
	 */

	public static Mts7Card verifyOnBackend(EmulatedMts7Card card, ParticipantPublicKeys keys) throws Exception {
		return new VerifyMts7CardFactory(keys).create(card.read());
	}

	/**
	 * Verify a card with the trust chain while it is read, with a challenge which is random, as a device does.
	 *
	 * @param card     the card
	 * @param keys     the issuer keys of the verifier
	 * @param executor runs the processor
	 * @return the verified card
	 * @throws Exception if the card could not be read, or is not verified. A problem with the verifier is the cause of an
	 *                   {@linkplain ExecutionException}, and is thrown without it.
	 */

	public static Mts7Card verifyOnDevice(EmulatedMts7Card card, ParticipantPublicKeys keys, Executor executor) throws Exception {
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
	 * Read a card, giving a processor what is read as it is read, and then have the processor verify it, here and now.
	 *
	 * @param processor the processor, which is not started
	 * @param card      the card
	 * @return the processor, for its verdict ({@linkplain Mts7Processor#waitForVerify(long)})
	 * @throws Exception if the card could not be read
	 */

	public static Mts7Processor process(Mts7Processor processor, EmulatedMts7Card card) throws Exception {
		new ProcessorMts7ApduExchangesFactory(new SecureRandom()).create(card, processor, null);
		processor.run();
		return processor;
	}
}
