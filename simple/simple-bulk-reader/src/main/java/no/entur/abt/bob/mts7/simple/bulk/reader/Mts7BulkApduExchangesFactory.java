package no.entur.abt.bob.mts7.simple.bulk.reader;

import static no.entur.abt.bob.mts7.api.apdu.Mts7CommandLengths.isWrongLengthResponse;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Random;

import no.entur.abt.bob.mts7.api.apdu.ResponseAPDU;
import no.entur.abt.bob.mts7.api.exception.Mts7Exception;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;
import no.entur.abt.bob.mts7.simple.reader.Mts7ReaderCommands;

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
 * It is for cards which are nearly all of the same kind, so that what they answer is known beforehand. The message is made for those, and has nothing which is
 * only there for the sake of the others: a card which does not do as expected is read too, but it may take more messages than when it is read one command at
 * a time, and sign twice.
 * <p>
 * The responses are then handed to the sequential factory, one by one, as the card is read: it asks for the commands as it would of the card itself, and
 * decides what the responses mean, so a card is blamed as it is when it is read command by command. A command which it does not ask for, such as the GET
 * RESPONSE of a card whose MTB came in one response, is left out of the exchanges. A command which it asks for which was not planned, such as a GET RESPONSE
 * for a longer response, or a command which is sent again with the Le which the card asked for, is sent in the next message, with what is left of the plan
 * after it. If the card has been sent commands by then which come after that, it is not known what state it is in, and it is read again from SELECT, one
 * command to a message.
 * <p>
 * INTERNAL AUTHENTICATE is the last command of the message, as it is when the card is read one command at a time. It cuts off what the card has left to
 * return, so the message stops before it while the card says that there is more of the MTB. Sending it before the MTB instead is optimistic, and saves
 * messages and commands in some cases. That is only tried in the test code of this artifact, by
 * <code>Mts7BulkInternalAuthenticateFirstApduExchangesFactory</code>, and the methods which it overrides are not part of the API.
 * <p>
 * Instances are thread safe (as long as the {@linkplain Random} is, which {@linkplain SecureRandom} is), so a single instance can be shared by all card
 * readers.
 */

public class Mts7BulkApduExchangesFactory {

	// What the cards seen so far answered to GET RESPONSE when they had nothing left to return (see docs/BULK_READ.md); not 61xx, which is that there is more
	// 6883: the Norway prototype 1 card, 6D00: the card of Fidesmo, 6F00: the card which the emulated card is modelled on
	private static final String[] NOTHING_LEFT = { "9000", "6883", "6D00", "6F00" };
	private static final String[] NOTHING_LEFT_OR_MORE = { "9000", "61XX", "6883", "6D00", "6F00" };
	static final String[] SUCCESS_OR_MORE = { "9000", "61XX" };
	static final String[] MORE = { "61XX" };
	static final String[] SUCCESS = { "9000" };

	/**
	 * The number of GET RESPONSE commands which are sent right after the first GET NEXT DATA, in case the card says that there is more of the MTB. The MTB of
	 * all the cards seen so far is 232 to 259 bytes, and some foreign cards will have a bigger one: one is enough for any MTB of up to 512 bytes.
	 */

	public static final int DEFAULT_SPECULATIVE_GET_RESPONSES = 1;

	protected final Random random;
	protected final int speculativeGetResponses;

	/**
	 * @param random                  where the challenge of each read comes from. As for {@linkplain Mts7ApduExchangesFactory#Mts7ApduExchangesFactory(Random)}, this
	 *                                is to be a {@linkplain SecureRandom}, or for tests only
	 * @param speculativeGetResponses the number of GET RESPONSE commands to send right after GET NEXT DATA, whether the card says that there is more of the MTB
	 *                                or not. Zero is enough for an MTB of up to 256 bytes, one for 512, and so on, and a card with a bigger MTB takes one
	 *                                more message for each 256 bytes. Each is a command which the card answers with an error if there is nothing left to
	 *                                return, which the cards seen so far do not mind (see <code>docs/BULK_READ.md</code>). A card which did not sign
	 *                                after that could only be read with zero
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
	 * length, and the select application response which is passed in says that the card returns longer responses.
	 * <p>
	 * A read of a card which does as the cards seen so far do takes one message, and no more than that is sent to it after the INTERNAL AUTHENTICATE which
	 * ends the read.
	 *
	 * @param bulkExchange              the card
	 * @param selectApplicationResponse the response to select application, which has been sent, and which the message is planned from. If it is null, SELECT is
	 *                                  the first command of the message, and the rest is planned for a response as those of the cards seen so far. A card is
	 *                                  read again, and signs twice, if its response has no application-related data. If it is a response to be continued
	 *                                  (61xx), the card is read one command to a message
	 * @return the exchanges
	 * @throws IOException   if the card cannot be reached, or the transport answers with more responses than there were instructions, or with none
	 * @throws Mts7Exception if the card does not respond with success ({@linkplain no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception}, a problem on the
	 *                       card side), or the response could not be retrieved ({@linkplain no.entur.abt.bob.mts7.api.exception.ReaderMts7Exception}, a problem
	 *                       with the reader)
	 */

	public Mts7ApduExchanges createCard(Mts7BulkExchange bulkExchange, byte[] selectApplicationResponse) throws IOException, Mts7Exception {
		byte[] internalAuthenticate = new ReadFactory(random, null, false).createInternalAuthenticateCommand();

		List<Planned> plan;
		if (isComplete(selectApplicationResponse)) {
			plan = plan(bulkExchange, selectApplicationResponse, internalAuthenticate);
		} else {
			// nothing planned: each command is sent on its own
			plan = Collections.emptyList();
		}
		boolean shortLengthPlanned = isPlanned(plan, Mts7ReaderCommands.getNextData(false));
		Pipeline pipeline = newPipeline(bulkExchange, plan);
		try {
			return new ReadFactory(random, internalAuthenticate, shortLengthPlanned).createCard(pipeline, selectApplicationResponse);
		} catch (PlanDivergedException e) {
			// the card has been sent commands which it was not to be sent yet, so it is not known which state it is in: start over with SELECT, and ask for
			// one command at a time
			return readOneCommandAtATime(bulkExchange);
		} catch (Mts7Exception e) {
			return readAgainAfter(e, pipeline, bulkExchange);
		}
	}

	/**
	 * The read failed with an exception from the card: it is that, unless the card was sent commands which make the read different from what the sequential
	 * read does, which a subclass can read again.
	 *
	 * @param failure      what the read failed with
	 * @param pipeline     what the card was sent
	 * @param bulkExchange the card
	 * @return the exchanges of a read which does not fail
	 * @throws Mts7Exception if the card is not read again (the failure), or if that read fails
	 * @throws IOException   if the card cannot be reached
	 */

	Mts7ApduExchanges readAgainAfter(Mts7Exception failure, Pipeline pipeline, Mts7BulkExchange bulkExchange) throws IOException, Mts7Exception {
		throw failure;
	}

	// from SELECT, and with INTERNAL AUTHENTICATE last
	final Mts7ApduExchanges readOneCommandAtATime(Mts7BulkExchange bulkExchange) throws IOException, Mts7Exception {
		return new Mts7ApduExchangesFactory(random).createCard(new Pipeline(bulkExchange, Collections.<Planned>emptyList(), SUCCESS_OR_MORE, 0), null);
	}

	// whether the select application response is complete, so that the read can be planned
	private static boolean isComplete(byte[] selectApplicationResponse) {
		if (selectApplicationResponse == null) {
			// SELECT is to be sent, as the first command of the plan
			return true;
		}
		// SELECT has been sent: complete if it was answered with success, and not to be continued (61xx) or an error
		return ResponseAPDU.isSuccess(selectApplicationResponse);
	}

	private static boolean isPlanned(List<Planned> plan, byte[] command) {
		for (Planned planned : plan) {
			if (planned.isFor(command)) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The commands which the sequential factory sends to a card which does as the cards seen so far do, with the GET RESPONSE which it sends if the card says
	 * that there is more of the MTB. A command which is not needed if the card does as expected is <i>speculative</i>.
	 */

	private List<Planned> plan(Mts7BulkExchange bulkExchange, byte[] selectApplicationResponse, byte[] internalAuthenticate) {
		List<Planned> plan = new ArrayList<>();

		byte[] applicationRelatedData = selectApplicationResponse;
		if (selectApplicationResponse == null) {
			plan.add(new Planned(Mts7ReaderCommands.selectApplication(), false, SUCCESS));
			// not known, but there for all the cards seen so far
			applicationRelatedData = null;
		} else if (!Mts7ApduExchangesFactory.hasApplicationRelatedData(selectApplicationResponse)) {
			plan.add(new Planned(Mts7ReaderCommands.getApplicationRelatedData(), false, SUCCESS));
			// what it says about the length is not known until it is sent
			applicationRelatedData = null;
		}

		boolean extendedLength = Mts7ApduExchangesFactory.useExtendedLength(bulkExchange.isExtendedLengthSupported(), applicationRelatedData);

		addReadCommands(plan, extendedLength, internalAuthenticate);
		return plan;
	}

	/**
	 * What the pipeline is sent, and what it does when the factory asks for a command which was not planned.
	 *
	 * @param bulkExchange the card
	 * @param plan         the commands which were planned (none if each command is to be sent on its own)
	 * @return the pipeline
	 */

	Pipeline newPipeline(Mts7BulkExchange bulkExchange, List<Planned> plan) {
		return new Pipeline(bulkExchange, plan, SUCCESS_OR_MORE, 0);
	}

	/**
	 * Add the commands which read the MTB and sign, after those which SELECT and get the application-related data, in the order in which the sequential
	 * factory asks for them: GET NEXT DATA, the speculative GET RESPONSE commands, and INTERNAL AUTHENTICATE.
	 * <p>
	 * Each command lets the next be sent only if the card has returned all of what the next is not for: that there is more of the MTB is for a GET RESPONSE, so
	 * INTERNAL AUTHENTICATE, which cuts off what the card has left to return, is not sent while there is more. A command which the card does not answer so, or a
	 * GET NEXT DATA which it rejects, stops the message: the card is not asked to sign when the read is bound to fail, and it is not sent a command which it was
	 * not meant to be sent.
	 * <p>
	 * But for one case, which is not solved: an accept list is the same whatever the card answered before it, so a card which says that there is more of the
	 * MTB (61xx), and then answers GET RESPONSE with one of the statuses which a card with nothing left answers, is asked to sign, and the read fails. No card
	 * seen so far does so. Stopping the message there would take a message more for every card whose MTB is in one response, and telling the two apart takes
	 * an instruction which is only sent after 61xx, which {@linkplain Mts7BulkExchange} does not have.
	 *
	 * @param plan                 the commands so far
	 * @param extendedLength       true if the MTB is asked for with an extended Le
	 * @param internalAuthenticate the INTERNAL AUTHENTICATE command, with the challenge
	 */

	void addReadCommands(List<Planned> plan, boolean extendedLength, byte[] internalAuthenticate) {
		// that there is more of the MTB lets the first speculative GET RESPONSE be sent, if there is one
		plan.add(new Planned(Mts7ReaderCommands.getNextData(extendedLength), false, speculativeGetResponses == 0 ? SUCCESS : SUCCESS_OR_MORE));
		for (int i = 0; i < speculativeGetResponses; i++) {
			boolean last = i == speculativeGetResponses - 1;
			plan.add(new Planned(Mts7ReaderCommands.getResponse(extendedLength), true, last ? NOTHING_LEFT : NOTHING_LEFT_OR_MORE));
		}
		plan.add(new Planned(internalAuthenticate, false));
	}

	static final class Planned {

		private final byte[] command;
		private final boolean speculative;
		private final Mts7BulkInstruction instruction;
		// if it is sent before the command which the sequential factory asks for before it: the one which it is sent before
		private Planned sentBefore;
		private boolean sent;
		private byte[] response;

		Planned(byte[] command, boolean speculative, String... accept) {
			this.command = command.clone();
			this.speculative = speculative;
			this.instruction = Mts7BulkInstruction.of(command, accept);
		}

		// it is sent before the other, which the sequential factory asks for before it
		void sentBefore(Planned other) {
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

	static final class Pipeline implements Mts7Exchange {

		private final Mts7BulkExchange bulkExchange;
		private final List<Planned> plan;
		// what lets a command which was not planned be followed by a speculative GET RESPONSE: only that there is more, if nothing is held back by it
		private final String[] acceptBeforeGetResponse;
		// the number of speculative GET RESPONSE commands which are sent with a GET RESPONSE which was not planned, which is for a response in more parts than
		// were planned, and only if nothing which comes after them can cut off what the card has left to return (zero if it can)
		private final int appendedGetResponses;
		// the first planned command which the sequential factory may ask for
		private int next = 0;
		// whether the last response which the sequential factory got says that there is more
		private boolean more = false;

		Pipeline(Mts7BulkExchange bulkExchange, List<Planned> plan, String[] acceptBeforeGetResponse, int appendedGetResponses) {
			this.bulkExchange = bulkExchange;
			this.plan = plan;
			this.acceptBeforeGetResponse = acceptBeforeGetResponse;
			this.appendedGetResponses = appendedGetResponses;
		}

		// true if a command was sent before the one which the sequential factory asks for before it (see Planned.sentBefore)
		boolean hasSentEarly() {
			for (Planned planned : plan) {
				if (planned.isSentEarly() && planned.sent) {
					return true;
				}
			}
			return false;
		}

		@Override
		public byte[] transceive(byte[] command) throws IOException {
			int index = indexOfPlanned(command);
			if (index != -1) {
				Planned planned = plan.get(index);
				while (!planned.sent) {
					// at least one more command is sent each time: at the least, the first of the message
					sendFrom(index);
				}
				next = index + 1;
				more = isMore(planned.response);
				return planned.response != null ? planned.response.clone() : null;
			}

			// a command which was sent early is not one which comes after the one which was asked for
			for (int i = next; i < plan.size(); i++) {
				if (plan.get(i).sent && !plan.get(i).isSentEarly()) {
					throw new PlanDivergedException();
				}
			}
			byte[] response = sendResuming(command);
			more = isMore(response);
			return response;
		}

		private static boolean isMore(byte[] response) {
			return response != null && response.length >= 2 && (response[response.length - 2] & 0xFF) == 0x61;
		}

		// The planned command which the sequential factory asks for, or -1 if it is not the next which is planned. A speculative command which it does not ask
		// for is skipped, unless the card had something to return when it was sent.
		private int indexOfPlanned(byte[] command) {
			for (int i = next; i < plan.size(); i++) {
				Planned planned = plan.get(i);
				if (planned.isFor(command)) {
					return i;
				}
				if (!planned.speculative) {
					// not skipped, so the command is not the next which is planned
					return -1;
				}
				if (planned.sent && more) {
					// the card returned the next part of the response to it, which would be lost
					return -1;
				}
			}
			return -1;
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
			if (next > 0 && isWrongLengthResponse(plan.get(next - 1).response)) {
				// The card rejected an extended Le, and the sequential factory goes on with a short one, also for GET RESPONSE: the planned ones which are
				// next have an extended Le, so they are not sent
				while (next < plan.size() && plan.get(next).isFor(Mts7ReaderCommands.getResponse(true))) {
					plan.remove(next);
				}
			}
			if (isGetResponse(command)) {
				// The response is in more parts than were planned, and the sequential factory goes on asking for the same GET RESPONSE for as long as the
				// card says that there is more: the next are sent with this one, each if the one before it said that there is more, as the ones which were
				// planned. What is planned after the response comes after the last of them, so it is only sent if the response is complete.
				for (int i = 0; i < appendedGetResponses; i++) {
					boolean last = i == appendedGetResponses - 1;
					plan.add(next + i, new Planned(command, true, last ? SUCCESS : MORE));
				}
			}
			List<Planned> rest = unsentFrom(next);
			String[] accept;
			if (rest.isEmpty()) {
				// nothing comes after it
				accept = new String[0];
			} else if (rest.get(0).speculative) {
				// a speculative GET RESPONSE comes after it
				accept = acceptBeforeGetResponse;
			} else {
				accept = SUCCESS;
			}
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
			return Arrays.equals(command, Mts7ReaderCommands.getResponse(true)) || Arrays.equals(command, Mts7ReaderCommands.getResponse(false));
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

	// the sequential factory, with the challenge which the plan has, and the short Le if the plan has that for the MTB
	private static final class ReadFactory extends Mts7ApduExchangesFactory {

		private final byte[] internalAuthenticate;
		private final boolean shortLengthPlanned;

		private ReadFactory(Random random, byte[] internalAuthenticate, boolean shortLengthPlanned) {
			super(random);
			this.internalAuthenticate = internalAuthenticate;
			this.shortLengthPlanned = shortLengthPlanned;
		}

		@Override
		protected byte[] createInternalAuthenticateCommand() {
			return internalAuthenticate != null ? internalAuthenticate.clone() : super.createInternalAuthenticateCommand();
		}

		@Override
		protected byte[] handleGetNextData(Mts7Exchange card, boolean extendedLength) throws IOException, Mts7Exception {
			if (!extendedLength || !shortLengthPlanned) {
				return super.handleGetNextData(card, extendedLength);
			}
			// The card said that it returns longer responses in the response to SELECT or GET DATA, which was in the message, so it has been asked for its MTB
			// with a short Le by then. Every card supports that, so the read goes on with it: asking with an extended Le would be to read the card again.
			try {
				return super.handleGetNextData(card, false);
			} catch (Mts7Exception e) {
				// not this card, so it is read again after all, with an extended Le
				throw new PlanDivergedException();
			}
		}
	}
}
