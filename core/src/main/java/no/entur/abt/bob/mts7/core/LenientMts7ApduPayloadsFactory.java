package no.entur.abt.bob.mts7.core;

import static no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory.getCommandPayload;
import static no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory.isContinue;
import static no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory.isGetApplicationRelatedDataCommand;
import static no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory.isGetDataCommand;
import static no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory.isGetNextDataCommand;
import static no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory.isInternalAuthenticateCommand;
import static no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory.isResponseCommand;
import static no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory.isSelectApplication;
import static no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory.isSuccess;

import java.io.ByteArrayOutputStream;
import java.util.List;

import no.entur.abt.bob.mts7.core.exception.MalformedCardCommandException;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchange;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;

/**
 * Extracts as much info as possible, also for partial reads, and from exchanges which are not as a reader following MTS7 sends them: what cannot be made
 * out is left out. Does not throw exceptions.
 * <p>
 * Note that no info can be trusted unless all checks are completed.
 * <p>
 * For the details of a card which is not verified, with {@linkplain LenientMts7CardFactory#create(Mts7ApduExchanges)}. To verify a card, the exchanges are
 * sorted out by {@linkplain Mts7ApduPayloadsFactory}, which says what is wrong with them.
 * <p>
 * Instances are thread safe, and without state.
 */

public class LenientMts7ApduPayloadsFactory {

	// CLA, INS, P1 and P2
	private static final int HEADER_LENGTH = 4;

	// SW1 and SW2
	private static final int STATUS_WORD_LENGTH = 2;

	/**
	 * @param mts7ApduExchanges the commands which were sent to the card, and its responses, as far as they go; may be null
	 * @return the payloads which could be made out, the others are not set
	 */

	public Mts7ApduPayloads createCard(Mts7ApduExchanges mts7ApduExchanges) {
		Mts7ApduPayloads payloads = new Mts7ApduPayloads();
		if (mts7ApduExchanges == null) {
			return payloads;
		}
		payloads.setTagId(mts7ApduExchanges.getTagId());

		List<Mts7ApduExchange> exchanges = mts7ApduExchanges.getExchanges();
		if (exchanges == null) {
			return payloads;
		}

		int index = 0;
		while (index < exchanges.size()) {
			Mts7ApduExchange first = exchanges.get(index);
			if (!isReadable(first)) {
				// An exchange without a command with a header, or without a response with a status word, says nothing. It is kept in its place, so that
				// the parts of a response before it and after it are not taken for one response.
				index++;
				continue;
			}

			// iterate over continue / "response" commands
			int endIndex = index + 1; // exclusive
			while (endIndex < exchanges.size()) {
				Mts7ApduExchange previous = exchanges.get(endIndex - 1);
				Mts7ApduExchange current = exchanges.get(endIndex);
				if (!isContinue(previous.getResponse())) {
					break;
				}
				if (!isReadable(current)) {
					// a part of the response is missing: the response ends with "there is more", so it is discarded below
					break;
				}
				if (!isResponseCommand(current.getCommand())) {
					break;
				}

				endIndex++;
			}

			Mts7ApduExchange last = exchanges.get(endIndex - 1);

			if (isSuccess(last.getResponse())) {
				// keep contents
				ByteArrayOutputStream bout = new ByteArrayOutputStream(2048);
				for (int i = index; i < endIndex; i++) {
					exchanges.get(i).writeResponsePayload(bout);
				}

				byte[] command = first.getCommand();
				if (isSelectApplication(command)) {
					payloads.setSelectApplicationOutput(bout.toByteArray());
				} else if (isGetApplicationRelatedDataCommand(command)) {
					// which a reader asks for when the select application response does not have it (MTS7 section 4.1.1)
					payloads.setApplicationRelatedDataOutput(bout.toByteArray());
				} else if (isInternalAuthenticateCommand(command)) {
					try {
						byte[] challenge = getCommandPayload(command);

						payloads.setInternalAuthenticateInput(challenge);
						payloads.setInternalAuthenticateOutput(bout.toByteArray());
					} catch (MalformedCardCommandException e) {
						// the lengths of the command do not add up, so the challenge is not known
					}
				} else if (isGetDataCommand(command) || isGetNextDataCommand(command)) {
					// the first MTB is the certificate of the card, as for the other factories: a card may have more
					if (!payloads.hasGetDataOutput()) {
						payloads.setGetDataOutput(bout.toByteArray());
					}
				}
			} else {
				// discard contents
			}

			index = endIndex;
		}

		return payloads;
	}

	private static boolean isReadable(Mts7ApduExchange exchange) {
		if (exchange == null) {
			return false;
		}
		byte[] command = exchange.getCommand();
		byte[] response = exchange.getResponse();

		return command != null && command.length >= HEADER_LENGTH && response != null && response.length >= STATUS_WORD_LENGTH;
	}
}
