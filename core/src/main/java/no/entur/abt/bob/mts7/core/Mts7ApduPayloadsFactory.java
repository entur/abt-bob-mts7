package no.entur.abt.bob.mts7.core;

import static no.entur.abt.bob.mts7.api.apdu.Mts7CommandLengths.commandMustBeAccepted;
import static no.entur.abt.bob.mts7.api.apdu.Mts7CommandLengths.isExtendedLengthCommand;
import static no.entur.abt.bob.mts7.api.apdu.Mts7CommandLengths.isWrongLeResponse;
import static no.entur.abt.bob.mts7.api.apdu.Mts7CommandLengths.isWrongLengthResponse;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import no.entur.abt.bob.mts7.api.exception.InsufficientCardCommandsException;
import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.exception.MalformedCardResponseException;
import no.entur.abt.bob.mts7.api.exception.ReaderMts7Exception;
import no.entur.abt.bob.mts7.api.exception.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.api.apdu.CommandAPDU;
import no.entur.abt.bob.mts7.api.apdu.Mts7CommandLengths;
import no.entur.abt.bob.mts7.core.exception.MalformedCardCommandException;
import no.entur.abt.bob.mts7.core.exception.MissingCardCommandsException;
import no.entur.abt.bob.mts7.core.exception.UnexpectedCardCommandException;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchange;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;

/**
 * Sorts out the payloads of the exchanges with a card, which the reader (for example the control client) sends us.
 * <p>
 * Instances are thread safe.
 */

public class Mts7ApduPayloadsFactory {

	/**
	 * The length of the challenge for internal authenticate: a SHA-256 hash (MTS7, section 4.1.4)
	 */

	public static final int CHALLENGE_LENGTH = 32;

	/**
	 * The part of the application identifier which is selected: the RID and the application (MTS7 section 4.1.1)
	 */

	protected static final byte[] APPLICATION_IDENTIFIER = { (byte) 0xA0, 0x00, 0x00, 0x07, (byte) 0x81, 0x01 };

	/**
	 * The length of the longest signature of a card: RSA with a modulus of 2048 bits (MTS7 section 2.1). A signature by EC with P-256 is 64 bytes.
	 */

	public static final int MAXIMUM_SIGNATURE_LENGTH = 256;

	/**
	 * The maximum number of GET RESPONSE commands for a single command, as in the readers in this library. A card which still says that there is more is to
	 * blame. A GET RESPONSE which the card did not execute because of its lengths (6700 or 6Cxx), and which the reader sent again, counts once.
	 */

	public static final int MAXIMUM_GET_RESPONSE_COMMANDS = 256;

	/**
	 * Sort out the payloads of the exchanges with a card: select application, get (next) data, and internal authenticate, in any order. Each command may be
	 * followed by get response for as long as the card says there is more (MTS7 section 2.1), and by the same command again if the card asks for another Le;
	 * these belong to the command which they follow. The order only counts for the same command more than once: the first MTB is used, and the last internal
	 * authenticate, if those before it were not successful.
	 *
	 * @param mts7ApduExchanges the exchanges with the card
	 * @return the payloads. A response which is not needed to check the card at door 2 may be missing because of a problem with the reader (the select
	 *         application response, the application-related data or the signature), which is then kept in the payloads for that response, to be reported once
	 *         the card has been checked as far as it can be (see {@linkplain Mts7ApduPayloads#getReaderProblem()})
	 * @throws ReaderMts7Exception      if the exchanges are not as a reader following MTS7 sends them (a problem with the reader): commands are missing
	 *                                  ({@linkplain MissingCardCommandsException}), too few to retrieve all of a response
	 *                                  ({@linkplain InsufficientCardCommandsException}), unexpected ({@linkplain UnexpectedCardCommandException}), or malformed
	 *                                  ({@linkplain MalformedCardCommandException}, {@linkplain MalformedCardResponseException})
	 * @throws InvalidCardMts7Exception if the card did not respond with success ({@linkplain UnexpectedCardResponseException}, a problem on the card side)
	 */

	public Mts7ApduPayloads createCard(Mts7ApduExchanges mts7ApduExchanges) throws ReaderMts7Exception, InvalidCardMts7Exception {

		List<Mts7ApduExchange> exchanges = mts7ApduExchanges == null ? null : mts7ApduExchanges.getExchanges();

		if (exchanges == null || exchanges.size() <= 2) {
			throw new MissingCardCommandsException();
		}
		for (Mts7ApduExchange exchange : exchanges) {
			checkExchange(exchange);
		}

		Mts7ApduPayloads payloads = new Mts7ApduPayloads();

		List<Chain> chains = toChains(exchanges);
		if (chains.size() <= 2) {
			throw new MissingCardCommandsException();
		}

		// the commands are told apart by what they are, not by where they are
		Chain selectApplication = null;
		Chain authenticate = null;
		for (Chain chain : chains) {
			if (isInternalAuthenticateCommand(chain.getCommand())) {
				// the last one
				authenticate = chain;
			} else if (selectApplication == null && isSelectApplication(chain.getCommand())) {
				selectApplication = chain;
			}
		}
		if (selectApplication == null || authenticate == null) {
			for (Chain chain : chains) {
				byte[] command = chain.getCommand();
				if (chain != selectApplication && !isInternalAuthenticateCommand(command) && !isGetDataCommand(command) && !isGetNextDataCommand(command)
						&& !isGetApplicationRelatedDataCommand(command)) {
					// says more than that one is missing
					throw new UnexpectedCardCommandException(command, chain.getHead().getResponse());
				}
			}
			throw new MissingCardCommandsException();
		}

		// Select application of the travel card application. The command is checked before the response, as the card can only answer the command it got.
		byte[] select = selectApplication.getCommand();
		byte[] applicationIdentifier = getCommandPayload(select);
		if (!startsWith(applicationIdentifier, APPLICATION_IDENTIFIER)) {
			// another application (MTS7 section 3.1.1)
			throw new UnexpectedCardCommandException(select, selectApplication.getHead().getResponse());
		}
		// A card which rejects GET RESPONSE with every length after it selected the application (61xx) is not blamed for that here: only the
		// application-related data is needed from the response, so the card gets to return it to GET DATA, and is to blame if it does not.
		InsufficientCardCommandsException selectProblem = checkChain(selectApplication, false);
		if (selectProblem != null && !selectApplication.hasContinue()) {
			// The card did not execute select application, which everything else depends on. A card which said that there is more of its response (61xx)
			// did, also if the rest could not be retrieved, as when it rejects the lengths of GET RESPONSE: the readers then read the card on.
			throw selectProblem;
		}

		if (selectProblem != null) {
			// The card has selected the application, but the rest of its response is missing. Only the application-related data is needed from it, which
			// the reader may also have retrieved with GET DATA.
			payloads.setSelectApplicationProblem(selectProblem);
		} else if (!isSuccess(selectApplication.getLast().getResponse())) {
			if (applicationIdentifier.length != APPLICATION_IDENTIFIER.length) {
				// only the RID and the application are submitted (MTS7 section 4.1.1), and the card need not have an application by a longer name
				throw new MalformedCardCommandException("Select application of an application identifier of " + applicationIdentifier.length + " bytes, not "
						+ APPLICATION_IDENTIFIER.length + ", which the card rejected with status word "
						+ toStatusWord(selectApplication.getLast().getResponse()));
			}
			throw new UnexpectedCardResponseException(selectApplication.getLast().getCommand(), selectApplication.getLast().getResponse());
		} else {
			// may be empty (MTS7 section 4.1.1), then the application-related data is retrieved with GET DATA
			payloads.setSelectApplicationOutput(selectApplication.getResponsePayload());
		}

		// the challenge SHALL be a SHA-256 hash (MTS7, section 4.1.4), and the signature is only returned if asked for (Le). Checked before the response, as
		// a card may well reject another command. If the card returned data to a command without Le anyway, the card is checked like any other, so that
		// a card which is not valid is not reported as a problem with the reader.
		CommandAPDU internalAuthenticate = parseCommand(authenticate.getCommand());
		byte[] challenge = internalAuthenticate.getData();
		if (challenge.length != CHALLENGE_LENGTH) {
			throw new MalformedCardCommandException("Challenge for internal authenticate of " + challenge.length + " bytes, not " + CHALLENGE_LENGTH);
		}
		if (internalAuthenticate.getNe() == 0 && !hasData(authenticate.getHead().getResponse())) {
			throw new MalformedCardCommandException("Internal authenticate without Le, so it does not ask for the signature, which the card did not return");
		}
		InsufficientCardCommandsException internalAuthenticateProblem = checkChain(authenticate);

		payloads.setInternalAuthenticateInput(challenge);
		if (internalAuthenticateProblem != null) {
			// the signature is missing, but the card can still be checked at door 2
			payloads.setInternalAuthenticateProblem(internalAuthenticateProblem);
		} else if (!isSuccess(authenticate.getLast().getResponse())) {
			if (internalAuthenticate.getNe() < MAXIMUM_SIGNATURE_LENGTH && !authenticate.isHeadSentAsAskedFor()) {
				// the card may not be able to return its signature within Le, unless it asked for that Le
				throw new MalformedCardCommandException(
						"Internal authenticate with Le for " + internalAuthenticate.getNe() + " bytes, less than the " + MAXIMUM_SIGNATURE_LENGTH
								+ " of a signature by RSA, which the card rejected with status word " + toStatusWord(authenticate.getLast().getResponse()));
			}
			throw new UnexpectedCardResponseException(authenticate.getLast().getCommand(), authenticate.getLast().getResponse());
		} else {
			payloads.setInternalAuthenticateOutput(authenticate.getResponsePayload());
		}

		// The rest must be GET (NEXT) DATA of the MTBs (7F21) or GET DATA of the application-related data (6E), possibly with an unsuccessful internal
		// authenticate.

		for (Chain chain : chains) {
			if (chain == selectApplication || chain == authenticate) {
				continue;
			}

			byte[] command = chain.getCommand();

			// there might be an authenticate before the last one which was not successful; if so then ignore it.
			if (isInternalAuthenticateCommand(command) && !isSuccess(chain.getLast().getResponse())) {
				continue;
			}

			boolean mobileTicketBundle = isGetDataCommand(command) || isGetNextDataCommand(command);
			if (!mobileTicketBundle && !isGetApplicationRelatedDataCommand(command)) {
				throw new UnexpectedCardCommandException(command, chain.getHead().getResponse());
			}
			checkGetCommand(command, chain.getHead().getResponse());
			InsufficientCardCommandsException problem = checkChain(chain);
			if (problem != null) {
				if (mobileTicketBundle) {
					// without the MTB, there is nothing to check the card with
					throw problem;
				}
				// the application-related data is not needed to check the card
				if (!payloads.hasApplicationRelatedDataProblem()) {
					payloads.setApplicationRelatedDataProblem(problem);
				}
				continue;
			}

			// the last exchange of the chain (i.e. not whatever happens to follow it) must be success
			byte[] response = chain.getLast().getResponse();
			if (mobileTicketBundle && payloads.hasGetDataOutput() && isReferencedDataNotFound(response)) {
				// there is no next MTB (MTS7 section 4.1.2), as when the reader looks for more than the first
				continue;
			}
			if (!isSuccess(response)) {
				throw new UnexpectedCardResponseException(chain.getLast().getCommand(), response);
			}

			if (mobileTicketBundle) {
				// the first MTB, whose public key the card is authenticated with (MTS7 appendix A)
				if (!payloads.hasGetDataOutput()) {
					payloads.setGetDataOutput(chain.getResponsePayload());
				}
			} else {
				payloads.setApplicationRelatedDataOutput(chain.getResponsePayload());
			}
		}

		if (payloads.getGetDataOutput() == null) {
			throw new MissingCardCommandsException();
		}

		return payloads;
	}

	/**
	 * A command and what follows it for the same response: the same command again, for as long as the card asks for another Le, and GET RESPONSE for as long as
	 * the card says that there is more. See {@linkplain Mts7ApduPayloadsFactory#toChains(List)} for how the exchanges are split into chains.
	 * <p>
	 * The head is the command as it was last sent, before any GET RESPONSE: the one which the card executed, and which the response of the chain is to. The
	 * exchanges before the head are the same command with lengths which the card rejected.
	 */

	protected static final class Chain {

		private final List<Mts7ApduExchange> exchanges = new ArrayList<>();

		// the command which the response is to: the last of the same command sent again
		private int head;

		public Chain(Mts7ApduExchange first) {
			exchanges.add(first);
		}

		/**
		 * Add the next exchange of the chain.
		 *
		 * @param exchange the exchange
		 * @param again    true if it is the command before it sent again with other lengths, false if it is GET RESPONSE for the rest of the response
		 */

		public void add(Mts7ApduExchange exchange, boolean again) {
			// The head moves only if it is the head itself which is sent again. A GET RESPONSE which is sent again with other lengths comes after the
			// head, and is just another exchange of the chain.
			if (again && head == exchanges.size() - 1) {
				head = exchanges.size();
			}
			exchanges.add(exchange);
		}

		public Mts7ApduExchange getHead() {
			return exchanges.get(head);
		}

		public byte[] getCommand() {
			return getHead().getCommand();
		}

		/**
		 * @param index the index of an exchange in the chain
		 * @return whether its command was sent again with the exact Le which the card asked for (6Cxx) in the response before it
		 */

		public boolean isSentAsAskedFor(int index) {
			if (index == 0) {
				return false;
			}
			byte[] response = exchanges.get(index - 1).getResponse();
			if (!isWrongLeResponse(response)) {
				return false;
			}
			int asked = (response[1] & 0xFF) == 0 ? 256 : response[1] & 0xFF;
			try {
				return new CommandAPDU(exchanges.get(index).getCommand()).getNe() == asked;
			} catch (RuntimeException e) {
				// a malformed command, which is the fault of the reader anyway
				return false;
			}
		}

		/**
		 * @return whether the command which the response is to was sent again with the exact Le which the card asked for (6Cxx)
		 */

		public boolean isHeadSentAsAskedFor() {
			return isSentAsAskedFor(head);
		}

		public Mts7ApduExchange getLast() {
			return exchanges.get(exchanges.size() - 1);
		}

		/**
		 * @return whether the card said that there is more of its response (61xx) to any of the commands, so that it has executed the command
		 */

		public boolean hasContinue() {
			for (Mts7ApduExchange exchange : exchanges) {
				if (isContinue(exchange.getResponse())) {
					return true;
				}
			}
			return false;
		}

		public List<Mts7ApduExchange> getExchanges() {
			return exchanges;
		}

		/**
		 * @return the payloads of the responses, from the head on, without the status words
		 */

		public byte[] getResponsePayload() {
			ByteArrayOutputStream bout = new ByteArrayOutputStream(2048);
			for (int i = head; i < exchanges.size(); i++) {
				exchanges.get(i).writeResponsePayload(bout);
			}
			return bout.toByteArray();
		}
	}

	/**
	 * Split the exchanges into chains: each command with the same command again for as long as the card asks for another Le, and the GET RESPONSE commands for
	 * as long as the card says that there is more.
	 * <p>
	 * The reader sends a handful of commands (select application, GET (NEXT) DATA, internal authenticate), but the exchanges have more than that: what the card
	 * answers decides what the reader has to send next to get all of a response. A chain is the exchanges which belong to one such command, so that the rest of
	 * the checks can look at one command and its complete response at a time. For example, these seven exchanges are three chains:
	 *
	 * <pre>
	 * SELECT                     9000         chain 1
	 * GET NEXT DATA (extended)   6700         chain 2: the card does not support extended length,
	 * GET NEXT DATA (short)      .. 61xx               returns the first part of the MTB,
	 * GET RESPONSE               .. 61xx               more of it,
	 * GET RESPONSE               .. 9000               and the rest
	 * INTERNAL AUTHENTICATE      6C40         chain 3: the card asks for an Le of 40,
	 * INTERNAL AUTHENTICATE      .. 9000               and returns the signature
	 * </pre>
	 *
	 * An exchange is added to the chain only if it is what the response before it called for:
	 * <ul>
	 * <li>after 61xx (there is more): GET RESPONSE,</li>
	 * <li>after 6Cxx (wrong Le), 6700 (wrong length), or any error to select application in extended length (see
	 * {@linkplain #isLengthRejection(byte[], byte[])}): the same command again. GET DATA and GET NEXT DATA of an MTB count as the same command, and so does GET
	 * RESPONSE sent again.</li>
	 * </ul>
	 * Anything else starts a new chain. So a chain ends either complete, when the card called for nothing more, or where the reader did not send what the card
	 * called for; {@linkplain #checkChain(Chain, boolean)} tells the two apart, and decides who is to blame for the latter.
	 * <p>
	 * The response of a chain is the response to its head: the command as it was last sent, before any GET RESPONSE. What the card answered to the same command
	 * with other lengths before that is not part of the response (6700 and 6Cxx are checking errors, so the card did not execute the command), and the parts
	 * from the head on are put together by {@linkplain Chain#getResponsePayload()}.
	 * <p>
	 * As the card writes the responses, the card decides how long a chain gets, but not what is in which chain: a response only ever ties the next exchange to
	 * the command which the card was answering, and only if the reader actually sent what the card called for. A card cannot make its response to one command
	 * count for another, and a command which the card did not call for (such as GET RESPONSE after a complete response) ends up in a chain of its own, where it
	 * is found to be unexpected. What a card can do is to make a chain long, or make it stop early, which is what {@linkplain #checkChain(Chain, boolean)}
	 * deals with.
	 *
	 * @param exchanges the exchanges, which have been checked to be complete
	 * @return the chains, in the order of the exchanges; each exchange is in exactly one chain
	 */

	protected static List<Chain> toChains(List<Mts7ApduExchange> exchanges) {
		List<Chain> chains = new ArrayList<>();
		int index = 0;
		while (index < exchanges.size()) {
			// the first exchange which is not part of the chain before it starts a new chain, whatever its command is
			Chain chain = new Chain(exchanges.get(index++));

			// then add the exchanges which follow for as long as each is what the response before it called for
			while (index < exchanges.size()) {
				Mts7ApduExchange previous = chain.getLast();
				Mts7ApduExchange next = exchanges.get(index);
				if (isContinue(previous.getResponse()) && isResponseCommand(next.getCommand())) {
					// the card said that there is more (61xx), and the reader asks for it: the rest of the response (MTS7 section 2.1)
					chain.add(next, false);
				} else if (isLengthRejection(previous.getCommand(), previous.getResponse()) && isSameCommand(previous.getCommand(), next.getCommand())) {
					// The card did not execute the command, but asked for it with other lengths (6Cxx, or 6700 to lengths which it need not accept),
					// and the reader sends it again. If it is the command of the chain (not a GET RESPONSE), this one is now the head, which the
					// response of the chain is to.
					chain.add(next, true);
				} else {
					// Not what the card called for: the card called for nothing (the chain is complete), or the reader did not follow up (the chain
					// stops early). Either way the next exchange belongs to another chain, and checkChain(..) decides who is to blame.
					break;
				}
				index++;
			}
			chains.add(chain);
		}
		return chains;
	}

	/**
	 * Check a chain: its GET RESPONSE commands are as MTS7 specifies them, and the reader retrieved all of the response.
	 * <p>
	 * A chain is one command and everything which was sent to get all of its response: the command again with other lengths, and GET RESPONSE. A chain is
	 * complete when its last response neither says that there is more (61xx) nor asks for the command again (6Cxx, or 6700 to lengths which the card need not
	 * accept). What that last response then is (success or not) is for the caller to check; this method only decides who is to blame for a chain which is not
	 * complete, from where it stops:
	 * <ul>
	 * <li>at 61xx: the reader did not send GET RESPONSE, so the reader is to blame,</li>
	 * <li>at 6Cxx, or at 6700 to an extended Le or to a short Le other than 00: the reader did not send the command again, so the reader is to blame.</li>
	 * </ul>
	 * <p>
	 * All of these responses are written by the card, and the reader only does what the card tells it to. So a card which is not valid, for example a cloned
	 * card which cannot sign the challenge, can sabotage the exchange: it can make a chain stop in a way which looks like the fault of the reader, so that it
	 * is reported as a problem with the reader instead of as an invalid card. A chain which stops although the reader did everything the card asked for is
	 * therefore the fault of the card:
	 * <ul>
	 * <li>The card keeps saying 61xx. Each GET RESPONSE gets another 61xx, so the response never ends, and a reader has to give up at some point. After
	 * {@value #MAXIMUM_GET_RESPONSE_COMMANDS} GET RESPONSE commands the card is to blame, where one which the card did not execute because of its lengths
	 * (6700 or 6Cxx), and which the reader sent again, counts once.</li>
	 * <li>The card asks for an exact Le (6Cxx), gets it, and rejects that too (6Cxx again, or 6700). It contradicts itself, so there is nothing more the reader
	 * could have sent.</li>
	 * <li>The card rejects a short Le of 00 with 6700. That is the last length a reader can send the command with (see
	 * {@linkplain Mts7CommandLengths#commandMustBeAccepted(byte[])}), so a card which says 61xx and then rejects GET RESPONSE with it, or rejects the command itself with it, cannot
	 * be read at all.</li>
	 * </ul>
	 * Only the last exchange of the chain is looked at for this, as what came before it was followed up by the reader. A card can also just stop responding, or
	 * return a response which is not success; neither ends up here, as the first never reaches the backend, and the second is a complete chain.
	 *
	 * @param chain the chain
	 * @return the problem with the reader if it did not retrieve all of the response: no GET RESPONSE after 61xx, or the command not sent again with other
	 *         lengths when the card asked for it; null if it did
	 * @throws MalformedCardCommandException   if a GET RESPONSE command is not as MTS7 specifies it (a problem with the reader)
	 * @throws UnexpectedCardResponseException if the card still says that there is more after {@value #MAXIMUM_GET_RESPONSE_COMMANDS} GET RESPONSE commands
	 *                                         (where one sent again after 6700 or 6Cxx counts once), asks for other lengths although it was sent the Le which it
	 *                                         asked for, or rejects the last command with wrong length (6700) although there are no other lengths to send it with
	 *                                         (see {@linkplain Mts7CommandLengths#commandMustBeAccepted(byte[])}) (a problem on the card side)
	 */

	protected static InsufficientCardCommandsException checkChain(Chain chain) throws MalformedCardCommandException, UnexpectedCardResponseException {
		return checkChain(chain, true);
	}

	/**
	 * Check a chain, see {@linkplain #checkChain(Chain)}.
	 * <p>
	 * The caller can keep the card from being blamed at once for rejecting the last length (6700 to a short Le of 00, or to GET RESPONSE with the Le which the
	 * card asked for), when the response of the chain is not needed: for select application, a card which said 61xx has selected the application, and only the application-related data is needed from the rest of the
	 * response, which the card can still return to GET DATA. The stop is then returned as a problem with the reader, which is only reported if the
	 * application-related data is missing in the end.
	 *
	 * @param chain         the chain
	 * @param noLengthsLeft whether the card is to blame for rejecting the last command with wrong length (6700) when there are no other lengths to send it
	 *                      with; if not, that is returned as a problem with the reader, for the caller to decide
	 * @return the problem with the reader if it did not retrieve all of the response; null if it did
	 * @throws MalformedCardCommandException   if a GET RESPONSE command is not as MTS7 specifies it (a problem with the reader)
	 * @throws UnexpectedCardResponseException if the chain stops although the reader did everything the card asked for (a problem on the card side)
	 */

	protected static InsufficientCardCommandsException checkChain(Chain chain, boolean noLengthsLeft)
			throws MalformedCardCommandException, UnexpectedCardResponseException {
		// Who is to blame for a chain which stops before all of the response was retrieved? Every response is written by the card, and the reader only
		// does what the card tells it to, so a card which is not valid (such as a cloned card, which cannot sign the challenge) can sabotage the exchange:
		// it can make the chain stop in a way which looks like the fault of the reader. So:
		//
		// - the reader is to blame if it did not do what the card asked for: no GET RESPONSE after 61xx, or the command not sent again after 6Cxx or
		// after 6700 to an extended Le,
		// - the card is to blame if the chain stops although the reader did everything the card asked for: the card
		// 1. keeps saying 61xx, so that the response never ends,
		// 2. rejects the Le which it asked for itself (6Cxx), or
		// 3. rejects a short Le of 00 with 6700, the last length a reader can send a command with.
		//
		// Only the last exchange decides, as the reader followed up on those before it. A chain whose last response is neither 61xx nor asks for the
		// command again is complete, whatever the response is, which the caller checks.

		// the GET RESPONSE commands are as MTS7 specifies them, and counted for (1); checking-error retries (6700/6Cxx) were not executed by the card
		int getResponseCommands = 0;
		for (Mts7ApduExchange exchange : chain.getExchanges()) {
			if (isResponseCommand(exchange.getCommand())) {
				checkGetCommand(exchange.getCommand(), exchange.getResponse());
				if (!isLengthRejection(exchange.getCommand(), exchange.getResponse())) {
					getResponseCommands++;
				}
			}
		}
		Mts7ApduExchange last = chain.getLast();
		if (isContinue(last.getResponse())) {
			if (getResponseCommands >= MAXIMUM_GET_RESPONSE_COMMANDS) {
				// (1) a card which keeps saying that there is more must not keep the reader busy forever, as the readers in this library also stop
				throw new UnexpectedCardResponseException(last.getCommand(), last.getResponse());
			}
			// the card has more, but the reader did not retrieve it
			return new InsufficientCardCommandsException(last.getCommand(), last.getResponse());
		}
		if (isLengthRejection(last.getCommand(), last.getResponse())) {
			// Whether the card rejected lengths which every card must accept, so that there are no other lengths to send the command with: the last
			// time the command was sent, or a time before it, if the card rejected the command every time since. A reader which goes on to other
			// lengths after that has not made anything worse.
			boolean noOtherLengths = false;
			List<Mts7ApduExchange> exchanges = chain.getExchanges();
			for (int i = exchanges.size() - 1; i >= 0; i--) {
				Mts7ApduExchange exchange = exchanges.get(i);
				if (!isLengthRejection(exchange.getCommand(), exchange.getResponse()) || !isSameCommand(exchange.getCommand(), last.getCommand())) {
					break;
				}
				if (isWrongLengthResponse(exchange.getResponse()) && commandMustBeAccepted(exchange.getCommand())) {
					noOtherLengths = true;
					break;
				}
			}
			if (noOtherLengths && !noLengthsLeft && !isResponseCommand(last.getCommand())) {
				// select application itself: complete, and the caller finds that the application is not selected
				return null;
			}
			// for select application, wrong length (6700) to GET RESPONSE is for the caller to decide, also to the Le which the card asked for, as the
			// reader then reads the card on
			boolean callerDecides = !noLengthsLeft && isResponseCommand(last.getCommand()) && isWrongLengthResponse(last.getResponse());
			if (!callerDecides && chain.isSentAsAskedFor(chain.getExchanges().size() - 1)) {
				// (2) the card asks again, or rejects the command, although it was sent the Le which it asked for
				throw new UnexpectedCardResponseException(last.getCommand(), last.getResponse());
			}
			if (noLengthsLeft && noOtherLengths) {
				// (3) the card rejects the last length which a reader can send the command with, so it cannot be read. Not for select application
				// (noLengthsLeft is false), where the card can still return the application-related data to GET DATA
				throw new UnexpectedCardResponseException(last.getCommand(), last.getResponse());
			}
			// the card asked for the command again, but the reader did not send it
			return new InsufficientCardCommandsException(
					"Command not sent again with other lengths, after the card rejected it with status word " + toStatusWord(last.getResponse()),
					last.getCommand(), last.getResponse());
		}
		// complete
		return null;
	}

	/**
	 * Whether the card rejected the lengths of a command: wrong Le, with the exact length in SW2 (6Cxx, ISO/IEC 7816-4 section 5.6), or wrong length (6700).
	 * These are checking errors, so the card did not execute the command, and a reader may send it again with other lengths. If it does, and the card then
	 * responds, the rejection is not held against anyone. If the rejection is the last of it, who is to blame depends on whether the card had to accept the
	 * lengths (see {@linkplain Mts7CommandLengths#commandMustBeAccepted(byte[])}), which {@linkplain #checkChain(Chain, boolean)} decides.
	 * <p>
	 * Select application in extended length is rejected with other status words too. Extended length is optional (MTS7 section 3.1.4), and whether a card
	 * supports it is not known before its application is selected, so a card need not make anything of such a command: it may not find the application
	 * identifier in it, and answer that the application is not found (6A82), as a card on a reader did. Any error (SW1 from 64 to 6F) to it is therefore
	 * the card rejecting the lengths. A warning (62xx or 63xx) is not: the card then did make out the command, and the response is about the application.
	 *
	 * @param command  the command
	 * @param response the response to it
	 * @return true if the card did not execute the command because of its lengths
	 */

	protected static boolean isLengthRejection(byte[] command, byte[] response) {
		if (response.length != 2) {
			return false;
		}
		if (isWrongLeResponse(response) || isWrongLengthResponse(response)) {
			return true;
		}
		return isError(response) && command.length >= 4 && isSelectApplication(command) && isExtendedLengthCommand(command);
	}

	/**
	 * @param response response APDU of a status word only
	 * @return whether a response of a status word only is an error: an execution error (SW1 64, 65 or 66) or a checking error (SW1 from 67 to 6F), and not
	 *         success, more (61xx) or a warning (62xx or 63xx) (ISO/IEC 7816-4 section 5.6)
	 */

	protected static boolean isError(byte[] response) {
		int sw1 = response[0] & 0xFF;
		return sw1 >= 0x64 && sw1 <= 0x6F;
	}

	/**
	 * Whether a command is the same as another one, apart from its lengths: the same header and the same data, or GET DATA and GET NEXT DATA of an MTB. A
	 * command with other data is another command, such as select of another application.
	 *
	 * @param command first command APDU
	 * @param other   second command APDU
	 * @return whether both APDUs represent the same command apart from lengths
	 */

	protected static boolean isSameCommand(byte[] command, byte[] other) {
		if ((isGetDataCommand(command) || isGetNextDataCommand(command)) && (isGetDataCommand(other) || isGetNextDataCommand(other))) {
			return true;
		}
		if (command[0] != other[0] || command[1] != other[1] || command[2] != other[2] || command[3] != other[3]) {
			return false;
		}
		try {
			return Arrays.equals(new CommandAPDU(command).getData(), new CommandAPDU(other).getData());
		} catch (RuntimeException e) {
			// a malformed command, whose data cannot be told from its lengths
			return Arrays.equals(command, other);
		}
	}

	protected static String toStatusWord(byte[] response) {
		return String.format("%02X%02X", response[response.length - 2] & 0xFF, response[response.length - 1] & 0xFF);
	}

	protected static byte[] getResponsePayload(byte[] apdu) {
		byte[] payload = new byte[apdu.length - 2];
		System.arraycopy(apdu, 0, payload, 0, payload.length);
		return payload;
	}

	/**
	 * @param apdu response APDU including the 2-byte status word
	 * @return the response payload without the trailing status word
	 * @deprecated use {@linkplain #getResponsePayload(byte[])}
	 */
	@Deprecated
	protected static byte[] getResposePayload(byte[] apdu) {
		return getResponsePayload(apdu);
	}

	protected static byte[] getCommandPayload(byte[] apdu) throws MalformedCardCommandException {
		return parseCommand(apdu).getData();
	}

	protected static CommandAPDU parseCommand(byte[] apdu) throws MalformedCardCommandException {
		try {
			return new CommandAPDU(apdu);
		} catch (RuntimeException e) {
			throw new MalformedCardCommandException("Malformed command", e);
		}
	}

	/**
	 * Check a command which gets data from the card (GET DATA, GET NEXT DATA or GET RESPONSE): it has no data, and asks for the response (Le), or the card
	 * would rightly return nothing. A command without Le which the card returned data to anyway is accepted, so that the card is checked.
	 *
	 * @param apdu     the command
	 * @param response the response to it
	 * @throws MalformedCardCommandException if the command is not like that (a problem with the reader)
	 */

	protected static void checkGetCommand(byte[] apdu, byte[] response) throws MalformedCardCommandException {
		CommandAPDU command = parseCommand(apdu);
		if (command.getNc() != 0) {
			throw new MalformedCardCommandException("Unexpected data in a command which gets data from the card");
		}
		if (command.getNe() == 0 && !hasData(response)) {
			throw new MalformedCardCommandException("Command which gets data from the card without Le, which the card did not return data to");
		}
	}

	/**
	 * @param response a response
	 * @return whether the card returned data, with success or saying that there is more (61xx)
	 */

	protected static boolean hasData(byte[] response) {
		return response.length > 2 && (isSuccess(response) || isContinue(response));
	}

	private static boolean startsWith(byte[] data, byte[] prefix) {
		if (data.length < prefix.length) {
			return false;
		}
		for (int i = 0; i < prefix.length; i++) {
			if (data[i] != prefix[i]) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Check that an exchange can be from a card: a command has at least the four bytes of its header, and a response at least the two bytes of its status word.
	 *
	 * @param exchange the exchange
	 * @throws ReaderMts7Exception if the exchange cannot be from a card (a problem with the reader): it is missing ({@linkplain MissingCardCommandsException}),
	 *                             or its command ({@linkplain MalformedCardCommandException}) or response ({@linkplain MalformedCardResponseException}) is
	 */

	protected static void checkExchange(Mts7ApduExchange exchange) throws ReaderMts7Exception {
		if (exchange == null) {
			throw new MissingCardCommandsException("Missing exchange");
		}
		byte[] command = exchange.getCommand();
		if (command == null || command.length < 4) {
			throw new MalformedCardCommandException("Malformed command: " + (command == null ? "missing" : command.length + " bytes"));
		}
		byte[] response = exchange.getResponse();
		if (response == null || response.length < 2) {
			throw new MalformedCardResponseException("Malformed response: " + (response == null ? "missing" : response.length + " bytes"));
		}
	}

	protected static boolean isSelectApplication(byte[] command) {
		int cla = command[0] & 0xFF;
		int ins = command[1] & 0xFF;
		int p1 = command[2] & 0xFF;
		int p2 = command[3] & 0xFF;

		return cla == 0x00 && ins == 0xA4 && p1 == 0x04 && p2 == 0x00;
	}

	protected static boolean isSelectApplication(int cla, int ins, int p1, int p2) {
		return cla == 0x00 && ins == 0xA4 && p1 == 0x04 && p2 == 0x00;
	}

	protected static boolean isGetDataCommand(int cla, int ins, int p1, int p2) {
		return cla == 0x00 && ins == 0xCA && p1 == 0x7F && p2 == 0x21;
	}

	protected static boolean isGetNextDataCommand(int cla, int ins, int p1, int p2) {
		return cla == 0x00 && ins == 0xCC && p1 == 0x7F && p2 == 0x21;
	}

	protected static boolean isResponseCommand(byte[] command) {
		int cla = command[0] & 0xFF;
		int ins = command[1] & 0xFF;
		int p1 = command[2] & 0xFF;
		int p2 = command[3] & 0xFF;

		return cla == 0x00 && ins == 0xC0 && p1 == 0x00 && p2 == 0x00;
	}

	protected static boolean isResponseCommand(int cla, int ins, int p1, int p2) {
		return cla == 0x00 && ins == 0xC0 && p1 == 0x00 && p2 == 0x00;
	}

	protected static boolean isInternalAuthenticateCommand(byte[] command) {
		int cla = command[0] & 0xFF;
		int ins = command[1] & 0xFF;
		int p1 = command[2] & 0xFF;
		int p2 = command[3] & 0xFF;

		return cla == 0x00 && ins == 0x88 && p1 == 0x00 && p2 == 0x00;
	}

	protected static boolean isInternalAuthenticateCommand(int cla, int ins, int p1, int p2) {
		return cla == 0x00 && ins == 0x88 && p1 == 0x00 && p2 == 0x00;
	}

	protected static boolean isContinue(byte[] response) {
		// with or without data in this part of the response
		return response.length >= 2 && (response[response.length - 2] & 0xFF) == 0x61;
	}

	protected static boolean isReferencedDataNotFound(byte[] response) {
		return response.length == 2 && (response[0] & 0xFF) == 0x6A && (response[1] & 0xFF) == 0x88;
	}

	protected static boolean isGetApplicationRelatedDataCommand(byte[] command) {
		int cla = command[0] & 0xFF;
		int ins = command[1] & 0xFF;
		int p1 = command[2] & 0xFF;
		int p2 = command[3] & 0xFF;

		return cla == 0x00 && ins == 0xCA && p1 == 0x00 && p2 == 0x6E;
	}

	public static boolean isSuccess(byte[] response) {
		return response.length >= 2 && (response[response.length - 2] & 0xFF) == 0x90 && (response[response.length - 1] & 0xFF) == 0x00;
	}

	protected static boolean isGetDataCommand(byte[] command) {
		int cla = command[0] & 0xFF;
		int ins = command[1] & 0xFF;
		int p1 = command[2] & 0xFF;
		int p2 = command[3] & 0xFF;

		return isGetDataCommand(cla, ins, p1, p2);
	}

	protected static boolean isGetNextDataCommand(byte[] command) {
		int cla = command[0] & 0xFF;
		int ins = command[1] & 0xFF;
		int p1 = command[2] & 0xFF;
		int p2 = command[3] & 0xFF;

		return isGetNextDataCommand(cla, ins, p1, p2);
	}

}
