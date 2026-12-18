package no.entur.abt.bob.mts7.simple.bulk.reader;

import static no.entur.abt.bob.mts7.simple.bulk.reader.Sequential.GET_NEXT_DATA;
import static no.entur.abt.bob.mts7.simple.bulk.reader.Sequential.GET_NEXT_DATA_SHORT_LENGTH;
import static no.entur.abt.bob.mts7.simple.bulk.reader.Sequential.GET_RESPONSE;
import static no.entur.abt.bob.mts7.simple.bulk.reader.Sequential.GET_RESPONSE_SHORT_LENGTH;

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
 * This is <b>optimistic</b>: it assumes that the card returns its MTB after it has signed, which the three real cards seen so far do. Nothing which comes after
 * INTERNAL AUTHENTICATE can cut anything off then, which is what held the message back:
 * <ul>
 * <li>A GET RESPONSE is only sent if the command before it said that there is more (61xx), so a card which returns all of its MTB to GET NEXT DATA is not sent
 * one which it answers with an error, and any number of them cost a card with a short MTB nothing.</li>
 * <li>A status of a GET RESPONSE which has not been seen costs no message, as it does not keep INTERNAL AUTHENTICATE from being sent.</li>
 * <li>An MTB in more responses than there are GET RESPONSE commands takes one message with only GET RESPONSE commands for each of the responses which the
 * first message did not cover: the one which the factory asks for, and as many more as there are in the first message, each sent only if the one before it
 * said that there is more. So each message covers <i>n</i> + 1 responses, and an MTB in <i>r</i> responses takes ⌈<i>r</i> / (<i>n</i> + 1)⌉ messages. Not for a
 * GET RESPONSE with the Le which the card asked for (6Cxx), which is for that part only.</li>
 * </ul>
 * The messages are the same as those of {@linkplain Mts7BulkApduExchangesFactory} for every card seen so far (one), so this saves card commands and messages in
 * the cases above, not in the common one.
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
	 * @param speculativeGetResponses the number of GET RESPONSE commands to send right after GET NEXT DATA, as the first message (see
	 *                                {@linkplain Mts7BulkApduExchangesFactory#Mts7BulkApduExchangesFactory(Random, int)}). They are only sent while the card says
	 *                                that there is more of the MTB (each is sent if the one before it was answered with 61xx), so more of them cost the card
	 *                                nothing if the MTB is short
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
	 * INTERNAL AUTHENTICATE is before GET NEXT DATA, and it is not for the card to say anything about it. Nothing which comes after it can cut anything off, so a
	 * GET RESPONSE is sent if the command before it was answered with 61xx, which is all that it is for: not to a card which returned all of its MTB. The last
	 * GET RESPONSE has no accept list, as nothing comes after it.
	 */

	@Override
	void addReadCommands(List<Planned> plan, boolean extendedLength, byte[] internalAuthenticate) {
		byte[] getNextDataCommand = extendedLength ? GET_NEXT_DATA : GET_NEXT_DATA_SHORT_LENGTH;
		byte[] getResponseCommand = extendedLength ? GET_RESPONSE : GET_RESPONSE_SHORT_LENGTH;

		Planned getNextData = new Planned(getNextDataCommand, false, speculativeGetResponses == 0 ? SUCCESS : MORE);
		plan.add(getNextData);
		for (int i = 0; i < speculativeGetResponses; i++) {
			boolean last = i == speculativeGetResponses - 1;
			plan.add(new Planned(getResponseCommand, true, last ? new String[0] : MORE));
		}
		Planned internalAuthenticateCommand = new Planned(internalAuthenticate, false);
		// the sequential factory asks for it last, and gets the response which was sent with the first message
		internalAuthenticateCommand.sentBefore(getNextData);
		plan.add(internalAuthenticateCommand);
	}

	/**
	 * A GET RESPONSE command which was not planned, which is for an MTB in more responses than were planned, is sent with as many more as there are in the
	 * first message, and only if the one before it says that there is more. A command which was not planned and is followed by a GET RESPONSE lets it be
	 * sent only if there is more. Nothing is appended to an empty plan, where each command is sent on its own.
	 */

	@Override
	Pipeline newPipeline(Mts7BulkExchange bulkExchange, List<Planned> plan) {
		return new Pipeline(bulkExchange, plan, MORE, plan.isEmpty() ? 0 : speculativeGetResponses);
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
