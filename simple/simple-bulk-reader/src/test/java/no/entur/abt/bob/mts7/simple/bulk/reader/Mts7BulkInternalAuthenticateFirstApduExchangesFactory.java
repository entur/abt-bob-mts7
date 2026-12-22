package no.entur.abt.bob.mts7.simple.bulk.reader;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.List;
import java.util.Random;

import no.entur.abt.bob.mts7.api.exception.Mts7Exception;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;

/**
 * <b>Test code, and not part of the artifact.</b> It is how the idea of sending INTERNAL AUTHENTICATE first was tried, on the emulated cards and on three real
 * ones (see <code>docs/BULK_READ.md</code>), and what <code>BulkCardReadingIntegrationTest</code> uses with <code>-Dmts7.bulk.internalAuthenticateFirst=true</code>.
 * <p>
 * Reads a card like {@linkplain Mts7BulkApduExchangesFactory}, and gets the same exchanges, but sends INTERNAL AUTHENTICATE <i>before</i> the MTB (after SELECT
 * and the application-related data, which it needs), where {@linkplain Mts7BulkApduExchangesFactory} sends it last, as it is when the card is read one command at
 * a time. The message is <code>[INTERNAL AUTHENTICATE, GET NEXT DATA, GET RESPONSE]</code>.
 * <p>
 * This is <b>optimistic</b>: it assumes that the card returns its signature in one response, and its MTB after it has signed, which the three real cards seen
 * so far do. Nothing comes after the MTB then, so nothing can cut off what the card has left of it, also if the side which holds the card cannot hold a command
 * back (see {@linkplain Mts7BulkExchange}). An MTB in more responses than there are GET RESPONSE commands is then read with one signature, where
 * {@linkplain Mts7BulkApduExchangesFactory} has to read the card again. With a side which does hold it back, the two take the same number of messages.
 * <p>
 * It costs a signature if the assumption does not hold: the card is asked to sign before it is known that it returns its MTB. If it does not, the read fails
 * with GET NEXT DATA rejected, or fails for another reason after the card has signed, and the card is read again from SELECT, one command to a message, with
 * INTERNAL AUTHENTICATE last: the exchanges and the exceptions are then those of the sequential read (if that fails too, its exception is thrown, with the
 * first as suppressed), and the signature counter of the card has gone up by one more.
 * <p>
 * The exchanges are not in the order in which the commands are sent. The plan is replayed through the sequential factory, which asks for INTERNAL AUTHENTICATE
 * last, and the response of a command which was sent early is kept until it asks, so the exchanges are in the order in which it asks, as they are for a card
 * which is read one command at a time. See <code>docs/BULK_READ.md</code>.
 * <p>
 * Instances are thread safe (as long as the {@linkplain Random} is, which {@linkplain SecureRandom} is), so a single instance can be shared by all card
 * readers.
 */

public class Mts7BulkInternalAuthenticateFirstApduExchangesFactory extends Mts7BulkApduExchangesFactory {

	/**
	 * @param random                  where the challenge of each read comes from (see {@linkplain Mts7BulkApduExchangesFactory#Mts7BulkApduExchangesFactory(Random, int)})
	 * @param speculativeGetResponses the number of GET RESPONSE commands to have in the message after GET NEXT DATA (see
	 *                                {@linkplain Mts7BulkApduExchangesFactory#Mts7BulkApduExchangesFactory(Random, int)})
	 * @throws IllegalArgumentException if the number of GET RESPONSE commands is negative
	 */

	public Mts7BulkInternalAuthenticateFirstApduExchangesFactory(Random random, int speculativeGetResponses) {
		super(random, speculativeGetResponses);
	}

	/**
	 * @param random where the challenge of each read comes from (see {@linkplain #Mts7BulkInternalAuthenticateFirstApduExchangesFactory(Random, int)})
	 */

	public Mts7BulkInternalAuthenticateFirstApduExchangesFactory(Random random) {
		super(random);
	}

	/**
	 * A factory which makes the challenge of each read with a new {@linkplain SecureRandom}, and sends {@linkplain #DEFAULT_SPECULATIVE_GET_RESPONSES}
	 * speculative GET RESPONSE commands.
	 */

	public Mts7BulkInternalAuthenticateFirstApduExchangesFactory() {
		super();
	}

	/**
	 * The same commands, with INTERNAL AUTHENTICATE sent before GET NEXT DATA. It is last in the plan, as the sequential factory asks for it last, and then
	 * gets the response which came first.
	 */

	@Override
	void addReadCommands(List<Planned> plan, boolean extendedLength, byte[] internalAuthenticate) {
		int getNextData = plan.size();
		super.addReadCommands(plan, extendedLength, internalAuthenticate);
		plan.get(plan.size() - 1).sentBefore(plan.get(getNextData));
	}

	/**
	 * The card was asked to sign before its MTB, and the read failed: if the card did not return its MTB because it had signed, the sequential read does not
	 * fail. It is read that way, and if it fails too, that is the exception, as it is when the card is read one command at a time.
	 */

	@Override
	Mts7ApduExchanges readAgainAfter(Mts7Exception failure, Pipeline pipeline, Mts7BulkExchange bulkExchange) throws IOException, Mts7Exception {
		if (!pipeline.hasSentEarly()) {
			throw failure;
		}
		try {
			return readOneCommandAtATime(bulkExchange);
		} catch (Mts7Exception | IOException | RuntimeException second) {
			second.addSuppressed(failure);
			throw second;
		}
	}
}
