package no.entur.abt.bob.mts7.test;

import java.util.List;

import javax.smartcardio.ATR;
import javax.smartcardio.Card;
import javax.smartcardio.CardException;
import javax.smartcardio.CardTerminal;
import javax.smartcardio.CardTerminals;
import javax.smartcardio.TerminalFactory;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;

public class ExternalReaderCardFactory {

	private static final Logger LOGGER = LoggerFactory.getLogger(ExternalReaderCardFactory.class);

	// how long to wait before the connection with a card is tried again, in milliseconds
	private static final long CONNECT_INTERVAL = 1000;

	@SuppressWarnings("restriction")
	public CardTerminal createCardReader(long timeout) throws CardException {
		TerminalFactory factory = TerminalFactory.getDefault();

		CardTerminals cardTerminals = factory.terminals();

		List<CardTerminal> list = cardTerminals.list();
		if (list.isEmpty()) {
			long deadline = System.currentTimeMillis() + timeout;

			while (true) {
				list = cardTerminals.list();
				if (!list.isEmpty()) {
					break;
				}
				if (System.currentTimeMillis() > deadline) {
					throw new CardException("No card terminals available after timeout of " + timeout + "ms");
				}
				Thread.yield();
			}
		}
		for (CardTerminal terminal : list) {
			configureTerminal(terminal);
		}
		List<CardTerminal> terminals = list;

		list = cardTerminals.list(CardTerminals.State.CARD_PRESENT);

		if (list.isEmpty()) {
			cardTerminals.waitForChange(timeout);
			list = cardTerminals.list(CardTerminals.State.CARD_PRESENT);
		}

		if (list.isEmpty()) {
			StringBuilder names = new StringBuilder();
			for (CardTerminal terminal : terminals) {
				if (names.length() > 0) {
					names.append(", ");
				}
				names.append(terminal.getName());
			}
			throw new CardException("No card present in any card terminal after timeout of " + timeout + "ms (terminals: " + names + ")");
		}
		return list.get(0);
	}

	private void configureTerminal(CardTerminal terminal) throws CardException {
		// NOOP
	}

	/**
	 * Connect with the card on a reader. javax.smartcardio sends GET RESPONSE itself when the card answers 61xx (it does by default, for T=0 and for T=1), and
	 * returns the parts as one response, so what comes back is the whole response of the card. For the responses as the card sent them, see
	 * {@linkplain #createRecordingCard(long)}.
	 * <p>
	 * If {@linkplain #createRecordingCard(long)} was called first in the same JVM, javax.smartcardio does not send GET RESPONSE here either, and the responses
	 * come as the card sent them: the JDK reads the setting once, when it first opens a channel to a card, and it holds for every card after that. Use a JVM of
	 * its own (such as a fork of its own in a test) for a recording.
	 * <p>
	 * A card on a reader may not power up the first time it is asked to (<code>pcscd</code> logs "Card absent or mute", and the connection fails with
	 * <code>SCARD_E_PROTO_MISMATCH</code> or <code>SCARD_E_NO_SMARTCARD</code>), so the connection is tried again, once a second, as long as that is before
	 * the timeout is up.
	 *
	 * @param timeout how long to wait for a reader, and for a card on it which powers up, in milliseconds
	 * @return the card
	 * @throws CardException if there is no reader, or no card on it which could be connected with
	 */

	@SuppressWarnings("restriction")
	public ExternalReaderCard createCard(long timeout) throws CardException {
		long deadline = System.currentTimeMillis() + timeout;

		CardTerminal cardTerminal = createCardReader(timeout);

		// Connect with the card
		Card card = connect(cardTerminal, deadline);

		ATR atr = card.getATR();

		System.out.println(ByteArrayHexStringConverter.toHexString(atr.getBytes()));
		System.out.println(ByteArrayHexStringConverter.toHexString(atr.getHistoricalBytes()));

		return new ExternalReaderCard(card.getBasicChannel(), card);
	}

	private static Card connect(CardTerminal cardTerminal, long deadline) throws CardException {
		while (true) {
			try {
				return cardTerminal.connect("*");
			} catch (CardException e) {
				// the next try would not be before the deadline
				if (deadline - System.currentTimeMillis() <= CONNECT_INTERVAL) {
					throw e;
				}
				LOGGER.info("Could not connect with the card, trying again: {}", e.getCause() != null ? e.getCause().getMessage() : e.getMessage());
				try {
					Thread.sleep(CONNECT_INTERVAL);
				} catch (InterruptedException interrupted) {
					Thread.currentThread().interrupt();
					throw e;
				}
			}
		}
	}

	/**
	 * Connect with the card on a reader, for a recording: the commands go to the card as they are, and the responses come back as the card sent them.
	 * javax.smartcardio is told not to send GET RESPONSE itself when the card answers 61xx, so that a recording has the response chaining of the card, and a
	 * reader which is tested with it has to ask for the rest of a response itself. The same setting also stops javax.smartcardio from sending a command again
	 * itself when the card answers 6Cxx (the Le which it asks for), so a recording has the command which the card rejected, and then the reader's own command
	 * with the new Le (see {@linkplain no.entur.abt.bob.mts7.test.record.RecordedResponses}). The two system properties
	 * (<code>sun.security.smartcardio.t0GetResponse</code> and <code>sun.security.smartcardio.t1GetResponse</code>) are set for the whole JVM, unless the
	 * caller has set them. The JDK reads them once, when it first opens a channel to a card, so they have no effect if something else in the JVM has used a
	 * card before, and they cannot be undone: {@linkplain #createCard(long)} returns the responses as the card sent them too after this.
	 *
	 * @param timeout how long to wait for a reader, and for a card on it which powers up, in milliseconds
	 * @return the card
	 * @throws CardException if there is no reader, or no card on it which could be connected with
	 */

	public ExternalReaderCard createRecordingCard(long timeout) throws CardException {
		System.getProperties().putIfAbsent("sun.security.smartcardio.t0GetResponse", "false");
		System.getProperties().putIfAbsent("sun.security.smartcardio.t1GetResponse", "false");

		return createCard(timeout);
	}

}
