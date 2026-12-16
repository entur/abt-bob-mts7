package no.entur.abt.bob.mts7.simple.reader;

import static no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory.GET_APPLICATION_RELATED_DATA_COMMAND;
import static no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory.GET_NEXT_DATA_COMMAND;
import static no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory.GET_NEXT_DATA_SHORT_LENGTH_COMMAND;
import static no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory.GET_RESPONSE_COMMAND;
import static no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory.GET_RESPONSE_SHORT_LENGTH_COMMAND;
import static no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory.SELECT_BOB_COMMAND;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Random;

import no.entur.abt.bob.mts7.api.exception.Mts7Exception;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;

/**
 * Reads a card like {@linkplain Mts7ApduExchangesFactory}, and gets the same exchanges, but sends the commands in as few messages as it can (see
 * {@linkplain Mts7BulkExchange}), for a transport where each message takes a while.
 * <p>
 * The commands which the sequential factory would send to a card which does as the cards seen so far do, are sent in one message: GET NEXT DATA for the MTB,
 * <i>a GET RESPONSE which is only needed if the card says that there is more of the MTB</i>, and INTERNAL AUTHENTICATE. The application is already selected,
 * so its response is passed in (and not sent again); the application-related data is in it for all the cards seen so far. That is one message for a card of
 * any MTB which is at most 512 bytes (two responses of 256 bytes), where reading one command at a time takes as many messages as there are commands. See
 * <code>docs/BULK_READ.md</code> for why, and what it assumes of the cards.
 * <p>
 * The responses are then handed to the sequential factory, one by one, as the card is read: it asks for the commands as it would of the card itself, and
 * decides what the responses mean, so a card is blamed as it is when it is read command by command. A command which it does not ask for, such as the GET
 * RESPONSE of a card whose MTB came in one response, is left out of the exchanges. A command which it asks for which was not planned, such as a GET RESPONSE
 * for a longer response, or a command which is sent again with the Le which the card asked for, is sent in a message of its own, as the sequential factory
 * does. If the card has been sent commands by then which come after that, it is not known what state it is in, and it is read again from SELECT, one command
 * to a message.
 * <p>
 * Instances are thread safe (as long as the {@linkplain Random} is, which {@linkplain SecureRandom} is), so a single instance can be shared by all card
 * readers.
 */

public class Mts7BulkApduExchangesFactory {

	// What the cards seen so far answered to GET RESPONSE when they had nothing left to return (see docs/BULK_READ.md); not 61xx, which is that there is more
	// 6883: the Norway prototype 1 card, 6D00: the card of Fidesmo, 6F00: the card which the emulated card is modelled on
	private static final String[] NOTHING_LEFT = { "9000", "6883", "6D00", "6F00" };
	private static final String[] NOTHING_LEFT_OR_MORE = { "9000", "61XX", "6883", "6D00", "6F00" };
	private static final String[] SUCCESS_OR_MORE = { "9000", "61XX" };
	private static final String[] SUCCESS = { "9000" };

	/**
	 * The number of GET RESPONSE commands which are sent right after the first GET NEXT DATA, in case the card says that there is more of the MTB. The MTB of
	 * all the cards seen so far is 232 to 259 bytes, so one is enough for them and any MTB of up to 512 bytes.
	 */

	public static final int DEFAULT_SPECULATIVE_GET_RESPONSES = 1;

	protected final Random random;
	protected final int speculativeGetResponses;

	/**
	 * @param random                  where the challenge of each read comes from. As for {@linkplain Mts7ApduExchangesFactory#Mts7ApduExchangesFactory(Random)}, this
	 *                                is to be a {@linkplain SecureRandom}, or for tests only
	 * @param speculativeGetResponses the number of GET RESPONSE commands to send right after GET NEXT DATA, whether the card says that there is more of the MTB
	 *                                or not. Zero sends none, so a card whose MTB does not fit in one response takes one more message. Each is a command
	 *                                which the card answers with an error if there is nothing left to return, which it does not mind (see
	 *                                <code>docs/BULK_READ.md</code>)
	 * @throws IllegalArgumentException if it is negative
	 */

	public Mts7BulkApduExchangesFactory(Random random, int speculativeGetResponses) {
		if (speculativeGetResponses < 0) {
			throw new IllegalArgumentException("Expected zero or more speculative GET RESPONSE commands, got " + speculativeGetResponses);
		}
		this.random = random;
		this.speculativeGetResponses = speculativeGetResponses;
	}

	/**
	 * @param random where the challenge of each read comes from (see {@linkplain #Mts7BulkApduExchangesFactory(Random, int)})
	 */

	public Mts7BulkApduExchangesFactory(Random random) {
		this(random, DEFAULT_SPECULATIVE_GET_RESPONSES);
	}

	/**
	 * A factory which makes the challenge of each read with a new {@linkplain SecureRandom}, and sends {@linkplain #DEFAULT_SPECULATIVE_GET_RESPONSES}
	 * speculative GET RESPONSE commands.
	 */

	public Mts7BulkApduExchangesFactory() {
		this(new SecureRandom());
	}

	/**
	 * Read the card: the application-related data if the select application response does not have it, the first MTB, and internal authenticate, in as few
	 * messages as possible. As {@linkplain Mts7ApduExchangesFactory#createCard(Mts7Exchange, byte[])}, with the same exceptions, and the same exchanges for the
	 * same card (apart from the challenge and the signature). The MTB is asked for with a short Le, unless the exchange says that the reader supports extended
	 * length, and the select application response says that the card returns longer responses.
	 * <p>
	 * A read of a card which does as the cards seen so far do takes one message, and no more than that is sent to it after the INTERNAL AUTHENTICATE which
	 * ends the read.
	 *
	 * @param bulkExchange              the card
	 * @param selectApplicationResponse the response to select application, which has been sent. If it is null, SELECT is the first command of the first message.
	 *                                  If it is a response to be continued (61xx), the card is read one command to a message
	 * @return the exchanges
	 * @throws IOException   if the card cannot be reached, or the transport answers with more responses than there were instructions, or with none
	 * @throws Mts7Exception if the card does not respond with success ({@linkplain no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception}, a problem on the
	 *                       card side), or the response could not be retrieved ({@linkplain no.entur.abt.bob.mts7.api.exception.ReaderMts7Exception}, a problem
	 *                       with the reader)
	 */

	public Mts7ApduExchanges createCard(Mts7BulkExchange bulkExchange, byte[] selectApplicationResponse) throws IOException, Mts7Exception {
		byte[] internalAuthenticate = new ReadFactory(random, null).createInternalAuthenticateCommand();

		List<Planned> plan = isComplete(selectApplicationResponse) ? plan(bulkExchange, selectApplicationResponse, internalAuthenticate)
				: Collections.<Planned>emptyList();
		try {
			return new ReadFactory(random, internalAuthenticate).createCard(new Pipeline(bulkExchange, plan), selectApplicationResponse);
		} catch (PlanDivergedException e) {
			// the card has been sent commands which it was not to be sent yet, so it is not known which state it is in: start over with SELECT, and ask for
			// one command at a time
			return new Mts7ApduExchangesFactory(random).createCard(new Pipeline(bulkExchange, Collections.<Planned>emptyList()), null);
		}
	}

	// SELECT is to be sent (no response), or has been, and was answered with success: its response is complete, and the read can be planned
	private static boolean isComplete(byte[] selectApplicationResponse) {
		return selectApplicationResponse == null || Mts7ApduExchangesFactory.isSuccess(selectApplicationResponse);
	}

	/**
	 * The commands which the sequential factory sends to a card which does as the cards seen so far do, with the GET RESPONSE which it sends if the card says
	 * that there is more of the MTB. A command which is not needed if the card does as expected is <i>speculative</i>.
	 */

	private List<Planned> plan(Mts7BulkExchange bulkExchange, byte[] selectApplicationResponse, byte[] internalAuthenticate) {
		List<Planned> plan = new ArrayList<>();

		byte[] applicationRelatedData = selectApplicationResponse;
		if (selectApplicationResponse == null) {
			plan.add(new Planned(SELECT_BOB_COMMAND, false, SUCCESS));
			// not known, but there for all the cards seen so far
			applicationRelatedData = null;
		} else if (!Mts7ApduExchangesFactory.hasApplicationRelatedData(selectApplicationResponse)) {
			plan.add(new Planned(GET_APPLICATION_RELATED_DATA_COMMAND, false, SUCCESS));
			// what it says about the length is not known until it is sent
			applicationRelatedData = null;
		}

		boolean extendedLength = Mts7ApduExchangesFactory.useExtendedLength(new ReaderOnly(bulkExchange), applicationRelatedData);

		// Each command lets the next be sent only if the card has returned all of what the next is not for: that there is more of the MTB is for a GET RESPONSE,
		// so INTERNAL AUTHENTICATE, which cuts off what the card has left to return, is not sent while there is more. A command which the card does not
		// answer so, or a GET NEXT DATA which it rejects, stops the message: the card is not asked to sign when the read is bound to fail, and it is not
		// sent a command which it was not meant to be sent.
		plan.add(new Planned(extendedLength ? GET_NEXT_DATA_COMMAND : GET_NEXT_DATA_SHORT_LENGTH_COMMAND, false,
				speculativeGetResponses > 0 ? SUCCESS_OR_MORE : SUCCESS));
		for (int i = 0; i < speculativeGetResponses; i++) {
			boolean last = i == speculativeGetResponses - 1;
			plan.add(new Planned(extendedLength ? GET_RESPONSE_COMMAND : GET_RESPONSE_SHORT_LENGTH_COMMAND, true, last ? NOTHING_LEFT : NOTHING_LEFT_OR_MORE));
		}
		plan.add(new Planned(internalAuthenticate, false));
		return plan;
	}

	private static final class Planned {

		private final byte[] command;
		private final boolean speculative;
		private final Mts7BulkInstruction instruction;

		private Planned(byte[] command, boolean speculative, String... accept) {
			this.command = command.clone();
			this.speculative = speculative;
			this.instruction = Mts7BulkInstruction.of(command, accept);
		}

		private boolean isFor(byte[] other) {
			return Arrays.equals(command, other);
		}
	}

	/**
	 * What the sequential factory is sent when it asks for a command, from the responses to the planned commands, which are sent when it first asks for one of
	 * them which has not been sent. It says so if the card has been sent commands which the sequential factory has not asked for, and asks for another.
	 */

	private static final class Pipeline implements Mts7Exchange {

		private final Mts7BulkExchange bulkExchange;
		private final List<Planned> plan;
		private final byte[][] responses;
		private final boolean[] sent;
		// the first planned command which the sequential factory may ask for
		private int next = 0;

		private Pipeline(Mts7BulkExchange bulkExchange, List<Planned> plan) {
			this.bulkExchange = bulkExchange;
			this.plan = plan;
			this.responses = new byte[plan.size()][];
			this.sent = new boolean[plan.size()];
		}

		@Override
		public byte[] transceive(byte[] command) throws IOException {
			// a speculative command which the sequential factory does not ask for is skipped: if it was sent, the card said that it had nothing to return
			int index = next;
			while (index < plan.size() && !plan.get(index).isFor(command) && plan.get(index).speculative) {
				index++;
			}
			if (index < plan.size() && plan.get(index).isFor(command)) {
				if (!sent[index]) {
					sendFrom(index);
				}
				next = index + 1;
				return responses[index] != null ? responses[index].clone() : null;
			}

			for (int i = next; i < plan.size(); i++) {
				if (sent[i]) {
					throw new PlanDivergedException();
				}
			}
			return sendResuming(command);
		}

		// Not planned, and nothing after it is sent: the read goes on from here, so it is sent with what is planned after it, which the sequential factory asks
		// for next if the card does as expected (there is none if what was asked for last was the last). What comes after it is only sent if the card has
		// returned all of what it is not for: INTERNAL AUTHENTICATE only after the whole response, and a GET RESPONSE after a response which may be in parts.
		private byte[] sendResuming(byte[] command) throws IOException {
			boolean resumes = next < plan.size();
			String[] accept = resumes ? (plan.get(next).speculative ? SUCCESS_OR_MORE : SUCCESS) : new String[0];
			List<Mts7BulkInstruction> instructions = new ArrayList<>(plan.size() - next + 1);
			instructions.add(Mts7BulkInstruction.of(command, accept));
			for (int i = next; i < plan.size(); i++) {
				instructions.add(plan.get(i).instruction);
			}
			List<byte[]> answer = bulkExchange.transceive(instructions);
			checkAnswer(answer, instructions.size());
			for (int i = 1; i < answer.size(); i++) {
				responses[next + i - 1] = answer.get(i);
				sent[next + i - 1] = true;
			}
			return answer.get(0);
		}

		// the commands from the planned one, in one message
		private void sendFrom(int index) throws IOException {
			List<Mts7BulkInstruction> instructions = new ArrayList<>(plan.size() - index);
			for (int i = index; i < plan.size(); i++) {
				instructions.add(plan.get(i).instruction);
			}
			List<byte[]> answer = bulkExchange.transceive(instructions);
			checkAnswer(answer, instructions.size());
			for (int i = 0; i < answer.size(); i++) {
				responses[index + i] = answer.get(i);
				sent[index + i] = true;
			}
		}

		private static void checkAnswer(List<byte[]> answer, int instructions) throws IOException {
			if (answer == null || answer.isEmpty() || answer.size() > instructions) {
				throw new IOException("Expected 1 to " + instructions + " responses to a message with " + instructions + " commands, got "
						+ (answer == null ? "none" : String.valueOf(answer.size())));
			}
		}

		@Override
		public boolean isExtendedLengthSupported() {
			return bulkExchange.isExtendedLengthSupported();
		}
	}

	// the sequential factory asked for a command which was not planned, after the card was sent a command which comes after that
	private static final class PlanDivergedException extends IOException {

		private static final long serialVersionUID = 1L;

		private PlanDivergedException() {
			super("The card was sent commands which come after the one which was asked for");
		}
	}

	// says whether the reader supports extended length, and nothing else, as the commands of a plan are not sent by it
	private static final class ReaderOnly implements Mts7Exchange {

		private final Mts7BulkExchange bulkExchange;

		private ReaderOnly(Mts7BulkExchange bulkExchange) {
			this.bulkExchange = bulkExchange;
		}

		@Override
		public byte[] transceive(byte[] data) throws IOException {
			throw new IllegalStateException("Not to be sent");
		}

		@Override
		public boolean isExtendedLengthSupported() {
			return bulkExchange.isExtendedLengthSupported();
		}
	}

	// the sequential factory, with the challenge which the plan has
	private static final class ReadFactory extends Mts7ApduExchangesFactory {

		private final byte[] internalAuthenticate;

		private ReadFactory(Random random, byte[] internalAuthenticate) {
			super(random);
			this.internalAuthenticate = internalAuthenticate;
		}

		@Override
		protected byte[] createInternalAuthenticateCommand() {
			return internalAuthenticate != null ? internalAuthenticate.clone() : super.createInternalAuthenticateCommand();
		}
	}
}
