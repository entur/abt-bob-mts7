package no.entur.abt.bob.mts7.simple.bulk.reader;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Random;

import no.entur.abt.bob.mts7.api.exception.Mts7Exception;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;
import no.entur.abt.bob.mts7.simple.reader.Mts7ReaderCommands;

/**
 * Reads a card like {@linkplain Mts7ApduExchangesFactory}, and gets the same exchanges, but sends the commands in as few messages as it can (see
 * {@linkplain Mts7BulkExchange}), for a transport where each message takes a while.
 * <p>
 * It is for cards which are nearly all of the same kind, so that what they answer is known beforehand. The commands which the sequential factory sends to such
 * a card are sent in one message: GET NEXT DATA for the MTB, and INTERNAL AUTHENTICATE. The application is already selected, so its response is passed in (and
 * not sent again); the application-related data is in it for all the cards seen so far. That is one message for a card whose MTB is at most 256 bytes, which is
 * one response, where reading one command at a time takes as many messages as there are commands. For cards with a longer MTB, there can be GET RESPONSE
 * commands in the message (see {@linkplain #Mts7BulkApduExchangesFactory(Random, int)}). See <code>docs/BULK_READ.md</code> for why, and what it assumes of the
 * cards.
 * <p>
 * Each command which another command relies on has success (<code>9000</code>) as its expected status. INTERNAL AUTHENTICATE cuts off what the card has left to
 * return, so it is only to be sent if the card has returned all of its MTB: if there is more (<code>61xx</code>), or the card does not return it, the card
 * reader stops, and the card is not asked to sign.
 * <p>
 * The message has nothing which is only there for the sake of the cards which do not do as expected. Such a card is read too, but it may take more messages
 * than when it is read one command at a time, and sign twice.
 * <p>
 * The responses are then handed to the sequential factory, one by one, as the card is read: it asks for the commands as it would of the card itself, and
 * decides what the responses mean, so a card is blamed as it is when it is read command by command. A command which it does not ask for, such as a GET RESPONSE
 * to a card which had nothing left to return, is left out of the exchanges. A command which it asks for which was not planned, such as a GET RESPONSE for a
 * longer response, or a command which is sent again with the Le which the card asked for, is sent in the next message, with what is left of the plan after it.
 * <p>
 * If the card has been sent commands by then which come after that, as by a card reader which cannot stop, it is not known what state it is in, and it is read
 * again from SELECT, one command to a message. So it is if the card reader did not return a response which is needed.
 * <p>
 * INTERNAL AUTHENTICATE is the last command of the message, as it is when the card is read one command at a time. Sending it before the MTB instead is
 * optimistic, and saves messages for a card with a longer MTB. That is only tried in the test code of this artifact, by
 * <code>Mts7BulkInternalAuthenticateFirstApduExchangesFactory</code>, and the methods which it overrides are not part of the API.
 * <p>
 * Instances are thread safe (as long as the {@linkplain Random} is, which {@linkplain SecureRandom} is), so a single instance can be shared by all card
 * readers.
 */

public class Mts7BulkApduExchangesFactory {

	// the card has done what it was asked, and returned all of the response
	private static final int SUCCESS = 0x9000;

	protected final Random random;
	protected final int speculativeGetResponses;

	/**
	 * @param random                  where the challenge of each read comes from. As for
	 *                                {@linkplain Mts7ApduExchangesFactory#Mts7ApduExchangesFactory(Random)}, this is to be a {@linkplain SecureRandom}, or for
	 *                                tests only
	 * @param speculativeGetResponses the number of GET RESPONSE commands to have in the message after GET NEXT DATA, for the rest of the MTB: as many as nearly
	 *                                all of the cards need. Zero is for an MTB of up to 256 bytes, one for up to 512, and so on. A card with a longer MTB takes
	 *                                more messages. A card with a shorter one is sent a GET RESPONSE which it has nothing left for, and answers it with an
	 *                                error: a card reader which checks the expected status stops there, so that card takes one message more. A card reader
	 *                                which cannot check it goes on, so there it only costs a command (see <code>docs/BULK_READ.md</code>)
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
	 * A factory for cards whose MTB is at most 256 bytes, with no GET RESPONSE in the message.
	 *
	 * @param random where the challenge of each read comes from (see {@linkplain #Mts7BulkApduExchangesFactory(Random, int)})
	 */

	public Mts7BulkApduExchangesFactory(Random random) {
		this(random, 0);
	}

	/**
	 * A factory for cards whose MTB is at most 256 bytes, with no GET RESPONSE in the message, which makes the challenge of each read with a new
	 * {@linkplain SecureRandom}.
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
	 * A read of a card which does as expected takes one message, and the card is sent the commands which it is sent when it is read one command at a time, and
	 * no others.
	 *
	 * @param bulkExchange              the card
	 * @param selectApplicationResponse the response to select application, which has been sent. If it is null, SELECT is the first command of the message, and
	 *                                  the rest is for a card whose response has the application-related data, as for all the cards seen so far. One whose
	 *                                  response does not is read again, and signs twice
	 * @return the exchanges
	 * @throws IOException   if the card cannot be reached, or the transport does not answer, or answers with more responses than there are commands
	 * @throws Mts7Exception if the card does not respond with success ({@linkplain no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception}, a problem on
	 *                       the card side), or the response could not be retrieved ({@linkplain no.entur.abt.bob.mts7.api.exception.ReaderMts7Exception}, a
	 *                       problem with the reader)
	 */

	public Mts7ApduExchanges createCard(Mts7BulkExchange bulkExchange, byte[] selectApplicationResponse) throws IOException, Mts7Exception {
		byte[] internalAuthenticate = new ReadFactory(random, null, false).createInternalAuthenticateCommand();
		boolean extendedLength = Mts7ApduExchangesFactory.useExtendedLength(bulkExchange.isExtendedLengthSupported(), selectApplicationResponse);

		// What comes after SELECT and the application-related data. If a command is needed for those, the sequential factory asks for it before any of these
		// have been sent, so it goes first in the message
		List<Planned> plan = new ArrayList<>();
		addReadCommands(plan, extendedLength, internalAuthenticate);

		Pipeline pipeline = new Pipeline(bulkExchange, plan);
		try {
			return new ReadFactory(random, internalAuthenticate, extendedLength).createCard(pipeline, selectApplicationResponse);
		} catch (PlanDivergedException e) {
			// the read cannot go on from what the card has been sent, so start over with SELECT, and ask for one command at a time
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

	/**
	 * Read the card from SELECT, as the sequential factory does, with one command to a message. There is nothing after the command to hold back, so it has no
	 * expected status, and the card reader is to return whatever the card responds with.
	 *
	 * @param bulkExchange the card
	 * @return the exchanges
	 * @throws Mts7Exception as {@linkplain Mts7ApduExchangesFactory#createCard(Mts7Exchange, byte[])}
	 * @throws IOException   if the card cannot be reached
	 */

	final Mts7ApduExchanges readOneCommandAtATime(Mts7BulkExchange bulkExchange) throws IOException, Mts7Exception {
		Mts7Exchange oneCommandAtATime = command -> {
			List<byte[]> responses = sendMessage(bulkExchange, Collections.singletonList(new Mts7BulkCommand(command.clone())));
			// a missing response is blamed on the reader
			return responses.isEmpty() ? null : responses.get(0);
		};
		return new Mts7ApduExchangesFactory(random).createCard(Mts7Exchange.withExtendedLength(oneCommandAtATime, bulkExchange.isExtendedLengthSupported()),
				null);
	}

	private static List<byte[]> sendMessage(Mts7BulkExchange bulkExchange, List<Mts7BulkCommand> message) throws IOException {
		List<byte[]> responses = bulkExchange.transceive(message);
		if (responses == null || responses.size() > message.size()) {
			throw new IOException("Expected at most " + message.size() + " responses, one for each command of the message, got "
					+ (responses == null ? "none" : String.valueOf(responses.size())));
		}
		return responses;
	}

	/**
	 * Add the commands which read the MTB and sign, as the sequential factory sends them to a card which does as expected, in the order in which it asks for
	 * them: GET NEXT DATA, the GET RESPONSE commands for the rest of the MTB, and INTERNAL AUTHENTICATE.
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
		// a GET RESPONSE for the rest of the MTB, which the sequential factory only asks for if the card says that there is more
		private final boolean speculative;
		// if it is sent before the command which the sequential factory asks for before it: the one which it is sent before
		private Planned sentBefore;
		private boolean sent;
		// null if it has not been sent, or if the card reader did not return the response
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
	 * them which has not been sent. It says so if the read cannot go on: if the card has been sent commands which the sequential factory has not asked for, and
	 * asks for another, or if the card reader did not return the response.
	 * <p>
	 * The plan is in the order in which the sequential factory asks for the commands. A command which is sent early is in the message where it is sent, which
	 * is before that order has got to it, and its response is there when the sequential factory asks for it.
	 */

	static final class Pipeline implements Mts7Exchange {

		private final Mts7BulkExchange bulkExchange;
		private final List<Planned> plan;
		// the first planned command which the sequential factory may ask for: the one before it is what it asked for last
		private int next = 0;

		Pipeline(Mts7BulkExchange bulkExchange, List<Planned> plan) {
			this.bulkExchange = bulkExchange;
			this.plan = plan;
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
			if (index == -1) {
				// not planned, so the read goes on from here: it is next, with what is planned after it, which the sequential factory asks for next if the card
				// does as expected
				index = next;
				plan.add(index, new Planned(command, false));
			}
			Planned planned = plan.get(index);
			while (!planned.sent) {
				if (isAnySentAfter(index)) {
					throw new PlanDivergedException("The card was sent commands which come after the one which was asked for");
				}
				// at least one more command is sent each time: at the least, the first of the message
				send(unsentFrom(index));
			}
			if (planned.response == null) {
				throw new PlanDivergedException("The card reader did not return the response");
			}
			next = index + 1;
			return planned.response;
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

		// true if the card was sent a command which comes after the planned one, so that it is not known what state it is in. One which was sent early does not
		// count, as it was meant to be sent before
		private boolean isAnySentAfter(int index) {
			for (int i = index + 1; i < plan.size(); i++) {
				if (plan.get(i).sent && !plan.get(i).isSentEarly()) {
					return true;
				}
			}
			return false;
		}

		// The commands from the planned one which have not been sent, in the order in which they are sent: in the order in which the sequential factory asks
		// for them, but for a command which is sent early, which is where the command which it is sent before is, if that is one of them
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

		// the commands, in one message
		private void send(List<Planned> message) throws IOException {
			List<Mts7BulkCommand> commands = new ArrayList<>(message.size());
			for (int i = 0; i < message.size(); i++) {
				commands.add(toBulkCommand(message, i));
			}
			List<byte[]> responses = sendMessage(bulkExchange, commands);

			boolean stopped = false;
			for (int i = 0; i < commands.size(); i++) {
				byte[] response = i < responses.size() ? responses.get(i) : null;
				boolean returned = response != null && response.length >= 2;
				if (stopped && !returned) {
					// the card reader has stopped before this one
					continue;
				}
				// The card has been sent it, also if its response is not there: the card reader had no reason to stop before it, and may leave out a response
				// which is not as expected
				Planned planned = message.get(i);
				planned.sent = true;
				planned.response = returned ? response : null;
				if (!commands.get(i).isExpected(response)) {
					stopped = true;
				}
			}
		}

		// A command of a message, with the status which the one after it relies on. It is a copy, as the transport can change what it is given
		private static Mts7BulkCommand toBulkCommand(List<Planned> message, int index) {
			byte[] command = message.get(index).command.clone();
			if (index == message.size() - 1) {
				// nothing comes after it
				return new Mts7BulkCommand(command);
			}
			if (message.get(index + 1).speculative) {
				// the card is expected to say that there is more (61xx), and how much that is, which is not known
				return new Mts7BulkCommand(command);
			}
			return new Mts7BulkCommand(command, SUCCESS);
		}

		@Override
		public boolean isExtendedLengthSupported() {
			return bulkExchange.isExtendedLengthSupported();
		}
	}

	// the read cannot go on from what the card has been sent, so the card is read again
	private static final class PlanDivergedException extends IOException {

		private static final long serialVersionUID = 1L;

		private PlanDivergedException(String message) {
			super(message);
		}
	}

	// the sequential factory, with the challenge which the plan has, and a short Le if the plan has that for the MTB
	private static final class ReadFactory extends Mts7ApduExchangesFactory {

		private final byte[] internalAuthenticate;
		private final boolean extendedLengthPlanned;

		private ReadFactory(Random random, byte[] internalAuthenticate, boolean extendedLengthPlanned) {
			super(random);
			this.internalAuthenticate = internalAuthenticate;
			this.extendedLengthPlanned = extendedLengthPlanned;
		}

		@Override
		protected byte[] createInternalAuthenticateCommand() {
			return internalAuthenticate != null ? internalAuthenticate.clone() : super.createInternalAuthenticateCommand();
		}

		@Override
		protected byte[] handleGetNextData(Mts7Exchange card, boolean extendedLength) throws IOException, Mts7Exception {
			if (!extendedLength || extendedLengthPlanned) {
				return super.handleGetNextData(card, extendedLength);
			}
			// The card said that it returns longer responses in the response to SELECT or GET DATA, which was in the message, so it has been asked for its MTB
			// with a short Le by then. Every card supports that, so the read goes on with it: asking with an extended Le would be to read the card again.
			try {
				return super.handleGetNextData(card, false);
			} catch (Mts7Exception e) {
				// not this card, so it is read again after all, with an extended Le
				throw new PlanDivergedException("The card does not return its MTB to a short Le");
			}
		}
	}
}
