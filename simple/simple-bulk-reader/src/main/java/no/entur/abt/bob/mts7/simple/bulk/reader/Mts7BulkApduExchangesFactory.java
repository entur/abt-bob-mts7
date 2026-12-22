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
 * a GET RESPONSE <i>which the card is only sent if it says that there is more of the MTB</i>, and INTERNAL AUTHENTICATE. The application is already selected,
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
 * return, so the message ends before it while the card says that there is more of the MTB. Sending it before the MTB instead is optimistic, and only saves
 * messages if the side which holds the card cannot hold a command back. That is only tried in the test code of this artifact, by
 * <code>Mts7BulkInternalAuthenticateFirstApduExchangesFactory</code>, and the methods which it overrides are not part of the API.
 * <p>
 * Instances are thread safe (as long as the {@linkplain Random} is, which {@linkplain SecureRandom} is), so a single instance can be shared by all card
 * readers.
 */

public class Mts7BulkApduExchangesFactory {

	/**
	 * The number of GET RESPONSE commands which are in the message after GET NEXT DATA, in case the card says that there is more of the MTB. The MTB of all
	 * the cards seen so far is 232 to 259 bytes, and some foreign cards will have a bigger one: one is enough for any MTB of up to 512 bytes.
	 */

	public static final int DEFAULT_SPECULATIVE_GET_RESPONSES = 1;

	protected final Random random;
	protected final int speculativeGetResponses;

	/**
	 * @param random                  where the challenge of each read comes from. As for {@linkplain Mts7ApduExchangesFactory#Mts7ApduExchangesFactory(Random)}, this
	 *                                is to be a {@linkplain SecureRandom}, or for tests only
	 * @param speculativeGetResponses the number of GET RESPONSE commands to have in the message after GET NEXT DATA, in case the card says that there is more
	 *                                of the MTB. Zero is enough for an MTB of up to 256 bytes, one for 512, and so on, and a card with a bigger MTB takes
	 *                                more messages. The card is only sent those which it has something to return to, so more of them only make the message
	 *                                longer. If the side which holds the card cannot hold a command back (see {@linkplain Mts7BulkExchange}), it is sent
	 *                                all of them, and answers with an error, which the cards seen so far do not mind (see <code>docs/BULK_READ.md</code>)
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
	 * A read of a card which does as the cards seen so far do takes one message, and the card is sent the commands which it is sent when it is read one command
	 * at a time, and no others.
	 *
	 * @param bulkExchange              the card
	 * @param selectApplicationResponse the response to select application, which has been sent, and which the message is planned from. If it is null, SELECT is
	 *                                  the first command of the message, and the rest is planned for a response as those of the cards seen so far. A card is
	 *                                  read again, and signs twice, if its response has no application-related data. If it is a response to be continued
	 *                                  (61xx), the card is read one command to a message
	 * @return the exchanges
	 * @throws IOException   if the card cannot be reached, or the transport does not answer with one response for each command
	 * @throws Mts7Exception if the card does not respond with success ({@linkplain no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception}, a problem on the
	 *                       card side), or the response could not be retrieved ({@linkplain no.entur.abt.bob.mts7.api.exception.ReaderMts7Exception}, a problem
	 *                       with the reader)
	 */

	public Mts7ApduExchanges createCard(Mts7BulkExchange bulkExchange, byte[] selectApplicationResponse) throws IOException, Mts7Exception {
		byte[] internalAuthenticate = new ReadFactory(random, null, false).createInternalAuthenticateCommand();

		Pipeline pipeline;
		if (isComplete(selectApplicationResponse)) {
			pipeline = new Pipeline(bulkExchange, plan(bulkExchange, selectApplicationResponse, internalAuthenticate), speculativeGetResponses);
		} else {
			// nothing planned: each command is sent on its own
			pipeline = oneCommandAtATime(bulkExchange);
		}
		boolean shortLengthPlanned = pipeline.isPlanned(Mts7ReaderCommands.getNextData(false));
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
		return new Mts7ApduExchangesFactory(random).createCard(oneCommandAtATime(bulkExchange), null);
	}

	private static Pipeline oneCommandAtATime(Mts7BulkExchange bulkExchange) {
		return new Pipeline(bulkExchange, Collections.<Planned>emptyList(), 0);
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

	/**
	 * The commands which the sequential factory sends to a card which does as the cards seen so far do, with the GET RESPONSE commands which it sends if the
	 * card says that there is more of the MTB, which are <i>speculative</i>.
	 */

	private List<Planned> plan(Mts7BulkExchange bulkExchange, byte[] selectApplicationResponse, byte[] internalAuthenticate) {
		List<Planned> plan = new ArrayList<>();

		byte[] applicationRelatedData = selectApplicationResponse;
		if (selectApplicationResponse == null) {
			plan.add(new Planned(Mts7ReaderCommands.selectApplication(), false));
			// not known, but there for all the cards seen so far
			applicationRelatedData = null;
		} else if (!Mts7ApduExchangesFactory.hasApplicationRelatedData(selectApplicationResponse)) {
			plan.add(new Planned(Mts7ReaderCommands.getApplicationRelatedData(), false));
			// what it says about the length is not known until it is sent
			applicationRelatedData = null;
		}

		boolean extendedLength = Mts7ApduExchangesFactory.useExtendedLength(bulkExchange.isExtendedLengthSupported(), applicationRelatedData);

		addReadCommands(plan, extendedLength, internalAuthenticate);
		return plan;
	}

	/**
	 * Add the commands which read the MTB and sign, after those which SELECT and get the application-related data, in the order in which the sequential
	 * factory asks for them: GET NEXT DATA, the GET RESPONSE commands for the rest of the MTB, and INTERNAL AUTHENTICATE.
	 * <p>
	 * INTERNAL AUTHENTICATE cuts off what the card has left to return. It is not sent while there is more of the MTB, nor if the card did not return it (see
	 * {@linkplain Mts7BulkExchange}), so the card is not asked to sign when the read is bound to fail.
	 *
	 * @param plan                 the commands so far
	 * @param extendedLength       true if the MTB is asked for with an extended Le
	 * @param internalAuthenticate the INTERNAL AUTHENTICATE command, with the challenge
	 */

	void addReadCommands(List<Planned> plan, boolean extendedLength, byte[] internalAuthenticate) {
		plan.add(new Planned(Mts7ReaderCommands.getNextData(extendedLength), false));
		for (int i = 0; i < speculativeGetResponses; i++) {
			plan.add(new Planned(Mts7ReaderCommands.getResponse(extendedLength), true));
		}
		plan.add(new Planned(internalAuthenticate, false));
	}

	static final class Planned {

		private final byte[] command;
		// a GET RESPONSE, which the sequential factory asks for if the card says that there is more
		private final boolean speculative;
		// if it is sent before the command which the sequential factory asks for before it: the one which it is sent before
		private Planned sentBefore;
		// null if it has not been sent
		private byte[] response;

		Planned(byte[] command, boolean speculative) {
			this.command = command;
			this.speculative = speculative;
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
		// the number of GET RESPONSE commands which are sent with one which was not planned, in case the card says that there is still more
		private final int speculativeGetResponses;
		// the first planned command which the sequential factory may ask for: the one before it is what it asked for last
		private int next = 0;

		Pipeline(Mts7BulkExchange bulkExchange, List<Planned> plan, int speculativeGetResponses) {
			this.bulkExchange = bulkExchange;
			this.plan = new ArrayList<>(plan);
			this.speculativeGetResponses = speculativeGetResponses;
		}

		boolean isPlanned(byte[] command) {
			for (Planned planned : plan) {
				if (planned.isFor(command)) {
					return true;
				}
			}
			return false;
		}

		// true if a command was sent before the one which the sequential factory asks for before it (see Planned.sentBefore)
		boolean hasSentEarly() {
			for (Planned planned : plan) {
				if (planned.isSentEarly() && planned.response != null) {
					return true;
				}
			}
			return false;
		}

		@Override
		public byte[] transceive(byte[] command) throws IOException {
			int index = indexOfPlanned(command);
			if (index == -1) {
				addToPlan(command);
				index = next;
			}
			Planned planned = plan.get(index);
			while (planned.response == null) {
				if (isAnySentAfter(index)) {
					throw new PlanDivergedException();
				}
				// at least one more command is sent each time: at the least, the first of the message
				List<Planned> message = unsentFrom(index);
				send(message);
				if (message.get(0).response == null) {
					// the response is missing, as the first is always sent: the sequential factory blames the reader for that
					return null;
				}
			}
			next = index + 1;
			return planned.response;
		}

		// what the sequential factory got last, or null if it has not asked for anything
		private byte[] lastResponse() {
			return next > 0 ? plan.get(next - 1).response : null;
		}

		private static boolean isMore(byte[] response) {
			return response != null && response.length >= 2 && (response[response.length - 2] & 0xFF) == 0x61;
		}

		// the planned command which the sequential factory asks for, or -1 if it is not the next which is planned (a speculative one which it does not ask for
		// is skipped)
		private int indexOfPlanned(byte[] command) {
			for (int i = next; i < plan.size(); i++) {
				if (plan.get(i).isFor(command)) {
					return i;
				}
				if (!plan.get(i).speculative) {
					return -1;
				}
			}
			return -1;
		}

		// The command was not planned, so the read goes on from here: it is next, with what is planned after it, which the sequential factory asks for next if
		// the card does as expected
		private void addToPlan(byte[] command) {
			byte[] lastResponse = lastResponse();
			if (isMore(lastResponse)) {
				// a GET RESPONSE, for a response in more parts than were planned
				addGetResponses(command);
			} else if (lastResponse != null && isWrongLengthResponse(lastResponse)) {
				// the card rejected an extended Le, and the sequential factory goes on with a short one, also for GET RESPONSE
				while (next < plan.size() && plan.get(next).speculative) {
					plan.remove(next);
				}
				addGetResponses(Mts7ReaderCommands.getResponse(false));
			}
			plan.add(next, new Planned(command, false));
		}

		// as many as there are after GET NEXT DATA, in case the card says that there is more
		private void addGetResponses(byte[] getResponse) {
			for (int i = 0; i < speculativeGetResponses; i++) {
				plan.add(next, new Planned(getResponse, true));
			}
		}

		// true if the card was sent a command which comes after the planned one, so that it is not known what state it is in. One which was sent early does not
		// count, as it was meant to be sent before
		private boolean isAnySentAfter(int index) {
			for (int i = index + 1; i < plan.size(); i++) {
				if (plan.get(i).response != null && !plan.get(i).isSentEarly()) {
					return true;
				}
			}
			return false;
		}

		// The commands from the planned one which have not been sent, in the order in which they are sent: in the order in which the sequential factory asks for
		// them, but for a command which is sent early, which is where the command which it is sent before is, if that is one of them
		private List<Planned> unsentFrom(int index) {
			List<Planned> unsent = new ArrayList<>();
			for (int i = index; i < plan.size(); i++) {
				if (plan.get(i).response == null) {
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

		// the commands, in one message, as copies: the transport can change what it is given
		private void send(List<Planned> message) throws IOException {
			List<byte[]> commands = new ArrayList<>(message.size());
			for (Planned planned : message) {
				commands.add(planned.command.clone());
			}
			List<byte[]> responses = bulkExchange.transceive(commands);
			if (responses == null || responses.size() != message.size()) {
				throw new IOException("Expected " + message.size() + " responses, one for each command of the message, got "
						+ (responses == null ? "none" : String.valueOf(responses.size())));
			}
			for (int i = 0; i < responses.size(); i++) {
				message.get(i).response = responses.get(i);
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
