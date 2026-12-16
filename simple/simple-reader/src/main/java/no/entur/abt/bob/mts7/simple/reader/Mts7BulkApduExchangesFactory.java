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
 * By default INTERNAL AUTHENTICATE is the last command of the message, as it is when the card is read one command at a time. It cuts off what the card has
 * left to return, so the message stops before it while the card says that there is more of the MTB. With <i>INTERNAL AUTHENTICATE first</i> (see
 * {@linkplain #Mts7BulkApduExchangesFactory(Random, int, boolean)}) it is sent before the MTB instead, which is optimistic: it assumes that the card returns
 * its MTB after it has signed. Nothing which comes after it can cut anything off then, so the GET RESPONSE commands are only sent while the card has more
 * to return, an MTB in more responses than there are GET RESPONSE commands takes one message with only GET RESPONSE commands for each of the responses
 * which the first message did not cover (the one which the factory asks for, and as many more as there are in the first message, each sent only if the one
 * before it said that there is more), and a status which has not been seen costs nothing. The exchanges are the same in either case: they are in the order in which the sequential factory asks for
 * the commands. If the assumption does not hold, the card is read again as it is by default.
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
	private static final String[] MORE = { "61XX" };
	private static final String[] SUCCESS = { "9000" };

	/**
	 * The number of GET RESPONSE commands which are sent right after the first GET NEXT DATA, in case the card says that there is more of the MTB. The MTB of
	 * all the cards seen so far is 232 to 259 bytes, so one is enough for them and any MTB of up to 512 bytes.
	 */

	public static final int DEFAULT_SPECULATIVE_GET_RESPONSES = 1;

	protected final Random random;
	protected final int speculativeGetResponses;
	protected final boolean internalAuthenticateFirst;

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
		this(random, speculativeGetResponses, false);
	}

	/**
	 * @param random                    where the challenge of each read comes from (see {@linkplain #Mts7BulkApduExchangesFactory(Random, int)})
	 * @param speculativeGetResponses   the number of GET RESPONSE commands to send right after GET NEXT DATA (see
	 *                                  {@linkplain #Mts7BulkApduExchangesFactory(Random, int)}). With INTERNAL AUTHENTICATE first they are only sent while the card
	 *                                  says that there is more of the MTB (each is sent if the one before it was answered with 61xx), so more of them cost the
	 *                                  card nothing if the MTB is short
	 * @param internalAuthenticateFirst true to send INTERNAL AUTHENTICATE before the MTB (after SELECT and the application-related data, which it needs),
	 *                                  rather than after it. This <b>assumes</b> that the card returns its MTB after it has signed, which the three real cards seen so far
	 *                                  do (see <code>docs/BULK_READ.md</code>). If it does not, the read fails with GET NEXT DATA rejected, and the
	 *                                  card is read again from SELECT, one command to a message, with INTERNAL AUTHENTICATE last: the exchanges
	 *                                  and the exceptions are then those of the sequential read, and the signature counter of the card has gone up by one more.
	 *                                  The card is also asked to sign before it is known that it returns its MTB, so the counter goes up for a card which does
	 *                                  not.
	 * @throws IllegalArgumentException if the number of GET RESPONSE commands is negative
	 */

	public Mts7BulkApduExchangesFactory(Random random, int speculativeGetResponses, boolean internalAuthenticateFirst) {
		if (speculativeGetResponses < 0) {
			throw new IllegalArgumentException("Expected zero or more speculative GET RESPONSE commands, got " + speculativeGetResponses);
		}
		this.random = random;
		this.speculativeGetResponses = speculativeGetResponses;
		this.internalAuthenticateFirst = internalAuthenticateFirst;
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
		// nothing is appended to an empty plan, where each command is sent on its own
		int appended = internalAuthenticateFirst && !plan.isEmpty() ? speculativeGetResponses : 0;
		Pipeline pipeline = new Pipeline(bulkExchange, plan, internalAuthenticateFirst ? MORE : SUCCESS_OR_MORE, appended);
		try {
			return new ReadFactory(random, internalAuthenticate).createCard(pipeline, selectApplicationResponse);
		} catch (PlanDivergedException e) {
			// the card has been sent commands which it was not to be sent yet, so it is not known which state it is in: start over with SELECT, and ask for
			// one command at a time
			return readOneCommandAtATime(bulkExchange);
		} catch (Mts7Exception e) {
			if (!pipeline.hasSentInternalAuthenticateFirst()) {
				throw e;
			}
			// The card was asked to sign before its MTB, and the read failed: if the card did not return its MTB because it had signed, the sequential read does
			// not fail. It is read that way, and if it fails too, that is the exception, as it is when the card is read one command at a time
			try {
				return readOneCommandAtATime(bulkExchange);
			} catch (Mts7Exception | IOException | RuntimeException second) {
				second.addSuppressed(e);
				throw second;
			}
		}
	}

	// from SELECT, and with INTERNAL AUTHENTICATE last
	private Mts7ApduExchanges readOneCommandAtATime(Mts7BulkExchange bulkExchange) throws IOException, Mts7Exception {
		return new Mts7ApduExchangesFactory(random).createCard(new Pipeline(bulkExchange, Collections.<Planned>emptyList(), SUCCESS_OR_MORE, 0), null);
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
		//
		// With INTERNAL AUTHENTICATE first it is sent before GET NEXT DATA, and it is not for the card to say anything about it. Nothing which comes after it
		// can cut anything off, so a GET RESPONSE is sent if the command before it was answered with 61xx, which is all that it is for: not to a card which
		// returned all of its MTB.
		Planned getNextData = new Planned(extendedLength ? GET_NEXT_DATA_COMMAND : GET_NEXT_DATA_SHORT_LENGTH_COMMAND, false,
				speculativeGetResponses == 0 ? SUCCESS : (internalAuthenticateFirst ? MORE : SUCCESS_OR_MORE));
		plan.add(getNextData);
		for (int i = 0; i < speculativeGetResponses; i++) {
			boolean last = i == speculativeGetResponses - 1;
			String[] accept = internalAuthenticateFirst ? (last ? new String[0] : MORE) : (last ? NOTHING_LEFT : NOTHING_LEFT_OR_MORE);
			plan.add(new Planned(extendedLength ? GET_RESPONSE_COMMAND : GET_RESPONSE_SHORT_LENGTH_COMMAND, true, accept));
		}
		Planned internalAuthenticateCommand = new Planned(internalAuthenticate, false);
		if (internalAuthenticateFirst) {
			internalAuthenticateCommand.sentBefore(getNextData);
		}
		plan.add(internalAuthenticateCommand);
		return plan;
	}

	private static final class Planned {

		private final byte[] command;
		private final boolean speculative;
		private final Mts7BulkInstruction instruction;
		// if it is sent before the command which the sequential factory asks for before it: the one which it is sent before
		private Planned sentBefore;
		private boolean sent;
		private byte[] response;

		private Planned(byte[] command, boolean speculative, String... accept) {
			this.command = command.clone();
			this.speculative = speculative;
			this.instruction = Mts7BulkInstruction.of(command, accept);
		}

		private void sentBefore(Planned other) {
			this.sentBefore = other;
		}

		private boolean isSentEarly() {
			return sentBefore != null;
		}

		private boolean isFor(byte[] other) {
			return Arrays.equals(command, other);
		}
	}

	/**
	 * What the sequential factory is sent when it asks for a command, from the responses to the planned commands, which are sent when it first asks for one of
	 * them which has not been sent. It says so if the card has been sent commands which the sequential factory has not asked for, and asks for another.
	 * <p>
	 * The plan is in the order in which the sequential factory asks for the commands. A command which is sent early is in the message where it is sent, which
	 * is before that order has got to it, and its response is there when the sequential factory asks for it.
	 */

	private static final class Pipeline implements Mts7Exchange {

		private final Mts7BulkExchange bulkExchange;
		private final List<Planned> plan;
		// what lets a command which was not planned be followed by a speculative GET RESPONSE: only that there is more, if nothing is held back by it
		private final String[] acceptBeforeGetResponse;
		// the number of speculative GET RESPONSE commands which are sent with a GET RESPONSE which was not planned, which is for a response in more parts than
		// were planned, and only if nothing which comes after them can cut off what the card has left to return (zero if it can)
		private final int appendedGetResponses;
		// the first planned command which the sequential factory may ask for
		private int next = 0;

		private Pipeline(Mts7BulkExchange bulkExchange, List<Planned> plan, String[] acceptBeforeGetResponse, int appendedGetResponses) {
			this.bulkExchange = bulkExchange;
			this.plan = plan;
			this.acceptBeforeGetResponse = acceptBeforeGetResponse;
			this.appendedGetResponses = appendedGetResponses;
		}

		private boolean hasSentInternalAuthenticateFirst() {
			for (Planned planned : plan) {
				if (planned.isSentEarly() && planned.sent) {
					return true;
				}
			}
			return false;
		}

		@Override
		public byte[] transceive(byte[] command) throws IOException {
			// a speculative command which the sequential factory does not ask for is skipped: if it was sent, the card said that it had nothing to return
			int index = next;
			while (index < plan.size() && !plan.get(index).isFor(command) && plan.get(index).speculative) {
				index++;
			}
			if (index < plan.size() && plan.get(index).isFor(command)) {
				Planned planned = plan.get(index);
				while (!planned.sent) {
					// at least one more command is sent each time: at the least, the first of the message
					sendFrom(index);
				}
				next = index + 1;
				return planned.response != null ? planned.response.clone() : null;
			}

			// a command which was sent early is not one which comes after the one which was asked for
			for (int i = next; i < plan.size(); i++) {
				if (plan.get(i).sent && !plan.get(i).isSentEarly()) {
					throw new PlanDivergedException();
				}
			}
			return sendResuming(command);
		}

		// The commands from the planned one which have not been sent, in the order in which they are sent: in the order in which the sequential factory asks for
		// them, but for a command which is sent early, which is where the command which it is sent before is, if that is one of them
		private List<Planned> unsentFrom(int index) {
			List<Planned> unsent = new ArrayList<>();
			for (int i = index; i < plan.size(); i++) {
				if (!plan.get(i).sent) {
					unsent.add(plan.get(i));
				}
			}
			List<Planned> ordered = new ArrayList<>(unsent);
			for (Planned planned : unsent) {
				if (planned.isSentEarly() && unsent.contains(planned.sentBefore)) {
					ordered.remove(planned);
					ordered.add(ordered.indexOf(planned.sentBefore), planned);
				}
			}
			return ordered;
		}

		// Not planned, and nothing after it is sent: the read goes on from here, so it is sent with what is planned after it, which the sequential factory asks
		// for next if the card does as expected (there is none if what was asked for last was the last). What comes after it is only sent if the card has
		// returned all of what it is not for: INTERNAL AUTHENTICATE only after the whole response, and a GET RESPONSE after a response which may be in parts.
		private byte[] sendResuming(byte[] command) throws IOException {
			if (isGetResponse(command)) {
				// The planned GET RESPONSE commands which are left are for the Le which the sequential factory has left, as the card rejected an extended one:
				// they would be rejected too, so they are not sent
				for (int i = plan.size() - 1; i >= next; i--) {
					if (plan.get(i).speculative && !plan.get(i).sent) {
						plan.remove(i);
					}
				}
				if (appendedGetResponses > 0) {
					// The response is in more parts than were planned, and the sequential factory goes on asking for the same GET RESPONSE for as long as the card
					// says that there is more: the next are sent with this one, each if the one before it said that there is more, as the ones which were planned
					for (int i = 0; i < appendedGetResponses; i++) {
						boolean last = i == appendedGetResponses - 1;
						plan.add(next + i, new Planned(command, true, last ? new String[0] : MORE));
					}
				}
			}
			List<Planned> rest = unsentFrom(next);
			String[] accept = rest.isEmpty() ? new String[0] : (rest.get(0).speculative ? acceptBeforeGetResponse : SUCCESS);
			List<Mts7BulkInstruction> instructions = new ArrayList<>(rest.size() + 1);
			instructions.add(Mts7BulkInstruction.of(command, accept));
			for (Planned planned : rest) {
				instructions.add(planned.instruction);
			}
			List<byte[]> answer = bulkExchange.transceive(instructions);
			checkAnswer(answer, instructions.size());
			for (int i = 1; i < answer.size(); i++) {
				rest.get(i - 1).response = answer.get(i);
				rest.get(i - 1).sent = true;
			}
			return answer.get(0);
		}

		// the GET RESPONSE which the sequential factory sends for each part of a response, with the Le which it starts with or the short one which it goes on with
		// if the card rejects the extended one. Not one with the Le which a card asked for (6Cxx), which is for that part only
		private static boolean isGetResponse(byte[] command) {
			return Arrays.equals(command, GET_RESPONSE_COMMAND) || Arrays.equals(command, GET_RESPONSE_SHORT_LENGTH_COMMAND);
		}

		// the commands from the planned one, in one message
		private void sendFrom(int index) throws IOException {
			List<Planned> ordered = unsentFrom(index);
			List<Mts7BulkInstruction> instructions = new ArrayList<>(ordered.size());
			for (Planned planned : ordered) {
				instructions.add(planned.instruction);
			}
			List<byte[]> answer = bulkExchange.transceive(instructions);
			checkAnswer(answer, instructions.size());
			for (int i = 0; i < answer.size(); i++) {
				ordered.get(i).response = answer.get(i);
				ordered.get(i).sent = true;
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
