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
	 * Connect with the card on a reader. The commands go to the card as they are, and the responses come back as the card sent them: javax.smartcardio is
	 * told not to send GET RESPONSE itself when the card answers 61xx (it does by default, for T=0 and for T=1, and returns the parts as one response), so
	 * that a recording has the response chaining of the card, and a reader which is tested with it has to ask for the rest of a response itself. The two
	 * system properties are left as they are if the caller has set them. The JDK reads them once, when it first opens a channel to a card, so they have no
	 * effect if something else in the JVM has used a card before.
	 *
	 * @param timeout how long to wait for a reader, and for a card on it, in milliseconds
	 * @return the card
	 * @throws CardException if there is no reader, or no card on it
	 */

	@SuppressWarnings("restriction")
	public ExternalReaderCard createCard(long timeout) throws CardException {
		System.getProperties().putIfAbsent("sun.security.smartcardio.t0GetResponse", "false");
		System.getProperties().putIfAbsent("sun.security.smartcardio.t1GetResponse", "false");

		CardTerminal cardTerminal = createCardReader(timeout);

		// Connect with the card
		Card card = cardTerminal.connect("*");

		ATR atr = card.getATR();

		System.out.println(ByteArrayHexStringConverter.toHexString(atr.getBytes()));
		System.out.println(ByteArrayHexStringConverter.toHexString(atr.getHistoricalBytes()));

		return new ExternalReaderCard(card.getBasicChannel(), card);
	}

}
