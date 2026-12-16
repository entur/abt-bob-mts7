package no.entur.abt.bob.mts7.simple.bulk.reader;

import java.security.SecureRandom;

import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;

/**
 * What the bulk factories take from the sequential factory: the commands which it sends, and what it decides from the responses. They are protected, for
 * subclasses, and so that is how they are reached from another package. Never instantiated.
 * <p>
 * The commands are not copied here, as the sequential factory does not copy them either: whoever sends one makes a copy of it for the others who get it.
 */

final class Sequential extends Mts7ApduExchangesFactory {

	static final byte[] SELECT_BOB = SELECT_BOB_COMMAND;
	static final byte[] GET_APPLICATION_RELATED_DATA = GET_APPLICATION_RELATED_DATA_COMMAND;
	static final byte[] GET_NEXT_DATA = GET_NEXT_DATA_COMMAND;
	static final byte[] GET_NEXT_DATA_SHORT_LENGTH = GET_NEXT_DATA_SHORT_LENGTH_COMMAND;
	static final byte[] GET_RESPONSE = GET_RESPONSE_COMMAND;
	static final byte[] GET_RESPONSE_SHORT_LENGTH = GET_RESPONSE_SHORT_LENGTH_COMMAND;

	private Sequential() {
		super(new SecureRandom());
	}

	// whether the response is success (9000)
	static boolean isSuccessful(byte[] response) {
		return isSuccess(response);
	}

	// whether the select application response has the application-related data
	static boolean hasApplicationRelatedDataIn(byte[] selectApplicationResponse) {
		return hasApplicationRelatedData(selectApplicationResponse);
	}

	// whether the commands which get the MTB have an extended Le, for this reader, and a card which says what it supports in the application-related data (or
	// null, which is not known)
	static boolean useExtendedLengthFor(Mts7Exchange card, byte[] applicationRelatedData) {
		return useExtendedLength(card, applicationRelatedData);
	}
}
