package no.entur.abt.bob.mts7.core;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.InsufficientCardCommandsException;
import no.entur.abt.bob.mts7.api.exception.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;
import no.entur.abt.bob.mts7.core.exception.MissingCardCommandsException;
import no.entur.abt.bob.mts7.core.exception.UnexpectedCardCommandException;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchange;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;

/**
 * The commands can be in any order, with GET RESPONSE after the command which it belongs to.
 */

public class Mts7ApduPayloadsFactoryOrderTest extends AbstractMts7ApduPayloadsFactoryTest {

	private static final List<Mts7ApduExchange> SELECT = command(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE);
	private static final List<Mts7ApduExchange> SELECT_IN_PARTS = command(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE_FIRST_PART,
			GET_RESPONSE_SHORT_COMMAND, SELECT_APPLICATION_RESPONSE_SECOND_PART);
	private static final List<Mts7ApduExchange> GET_APPLICATION_RELATED_DATA = command(GET_APPLICATION_RELATED_DATA_COMMAND,
			APPLICATION_RELATED_DATA_RESPONSE);
	private static final List<Mts7ApduExchange> GET_MTB = command(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE);
	// sent again with a short Le, and in parts
	private static final List<Mts7ApduExchange> GET_MTB_IN_PARTS = command(GET_NEXT_DATA_COMMAND, WRONG_LENGTH, GET_NEXT_DATA_COMMAND,
			GET_DATA_RESPONSE_FIRST_PART, GET_RESPONSE_COMMAND, GET_DATA_RESPONSE_SECOND_PART);
	private static final List<Mts7ApduExchange> AUTHENTICATE = command(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE);
	private static final List<Mts7ApduExchange> AUTHENTICATE_IN_PARTS = command(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE_FIRST_PART,
			GET_RESPONSE_SHORT_COMMAND, SIGNATURE_RESPONSE_SECOND_PART);

	// a command, with what follows it for the same response
	private static List<Mts7ApduExchange> command(byte[]... commandsAndResponses) {
		List<Mts7ApduExchange> exchanges = new ArrayList<>();
		for (int i = 0; i < commandsAndResponses.length; i += 2) {
			exchanges.add(new Mts7ApduExchange(commandsAndResponses[i], commandsAndResponses[i + 1]));
		}
		return exchanges;
	}

	@SafeVarargs
	private static Mts7ApduExchanges exchanges(List<Mts7ApduExchange>... commands) {
		return exchanges(Arrays.asList(commands));
	}

	private static Mts7ApduExchanges exchanges(List<List<Mts7ApduExchange>> commands) {
		Mts7ApduExchanges exchanges = new Mts7ApduExchanges();
		for (List<Mts7ApduExchange> command : commands) {
			command.forEach(exchanges::add);
		}
		return exchanges;
	}

	private static <T> List<List<T>> permutations(List<T> elements) {
		if (elements.isEmpty()) {
			return Collections.singletonList(Collections.emptyList());
		}
		List<List<T>> permutations = new ArrayList<>();
		for (int i = 0; i < elements.size(); i++) {
			List<T> rest = new ArrayList<>(elements);
			T first = rest.remove(i);
			for (List<T> permutation : permutations(rest)) {
				List<T> all = new ArrayList<>();
				all.add(first);
				all.addAll(permutation);
				permutations.add(all);
			}
		}
		return permutations;
	}

	@Test
	public void testAnyOrder() throws Exception {
		List<List<List<Mts7ApduExchange>>> orders = permutations(Arrays.asList(SELECT, GET_MTB, AUTHENTICATE));
		assertEquals(6, orders.size());
		for (List<List<Mts7ApduExchange>> order : orders) {
			assertEquals(expectedPayloads, factory.createCard(exchanges(order)));
			assertTrue(new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked()).create(exchanges(order)).isVerifiedPrivateKeyPresent());
		}
	}

	@Test
	public void testAnyOrderInParts() throws Exception {
		expectedPayloads.setApplicationRelatedDataOutput(APPLICATION_RELATED_DATA);

		List<List<List<Mts7ApduExchange>>> orders = permutations(
				Arrays.asList(SELECT_IN_PARTS, GET_APPLICATION_RELATED_DATA, GET_MTB_IN_PARTS, AUTHENTICATE_IN_PARTS));
		assertEquals(24, orders.size());
		for (List<List<Mts7ApduExchange>> order : orders) {
			assertEquals(expectedPayloads, factory.createCard(exchanges(order)));
		}
	}

	@Test
	public void testGetResponseWhichDoesNotFollowItsCommandIsNotAccepted() {
		// it is not known which response it is a part of
		List<Mts7ApduExchange> firstPart = command(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE_FIRST_PART);
		List<Mts7ApduExchange> secondPart = command(GET_RESPONSE_COMMAND, GET_DATA_RESPONSE_SECOND_PART);

		assertThrows(InsufficientCardCommandsException.class, () -> factory.createCard(exchanges(SELECT, firstPart, AUTHENTICATE, secondPart)));
		assertThrows(UnexpectedCardCommandException.class, () -> factory.createCard(exchanges(SELECT, secondPart, AUTHENTICATE, firstPart)));
	}

	@Test
	public void testFirstMobileTicketBundleIsKeptAroundInternalAuthenticate() throws Exception {
		List<Mts7ApduExchange> other = command(GET_NEXT_DATA_COMMAND, ByteArrayHexStringConverter.hexStringToByteArray("A09000"));
		List<Mts7ApduExchange> none = command(GET_NEXT_DATA_COMMAND, REFERENCED_DATA_NOT_FOUND);

		assertArrayEquals(MOBILE_TICKET_BUNDLE, factory.createCard(exchanges(SELECT, GET_MTB, AUTHENTICATE, other)).getGetDataOutput());
		assertEquals(expectedPayloads, factory.createCard(exchanges(AUTHENTICATE, SELECT, GET_MTB, none)));
		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges(SELECT, none, AUTHENTICATE, GET_MTB)));
	}

	@Test
	public void testLastInternalAuthenticateCounts() throws Exception {
		List<Mts7ApduExchange> failed = command(INTERNAL_AUTHENTICATE_COMMAND, NOT_SATISFIED);

		assertEquals(expectedPayloads, factory.createCard(exchanges(failed, SELECT, AUTHENTICATE, GET_MTB)));
		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges(SELECT, AUTHENTICATE, GET_MTB, failed)));
		// two signatures
		assertThrows(UnexpectedCardCommandException.class, () -> factory.createCard(exchanges(SELECT, AUTHENTICATE, GET_MTB, AUTHENTICATE)));
	}

	@Test
	public void testMissingCommandIsReaderProblem() {
		assertThrows(MissingCardCommandsException.class, () -> factory.createCard(exchanges(GET_APPLICATION_RELATED_DATA, GET_MTB, AUTHENTICATE)));
		assertThrows(MissingCardCommandsException.class, () -> factory.createCard(exchanges(SELECT, GET_APPLICATION_RELATED_DATA, GET_MTB)));
		assertThrows(MissingCardCommandsException.class, () -> factory.createCard(exchanges(AUTHENTICATE, GET_APPLICATION_RELATED_DATA, SELECT)));
	}

	@Test
	public void testOtherCommandIsReaderProblem() {
		// SELECT by file identifier
		List<Mts7ApduExchange> other = command(ByteArrayHexStringConverter.hexStringToByteArray("00A40000023F00"), SUCCESS);

		assertThrows(UnexpectedCardCommandException.class, () -> factory.createCard(exchanges(other, GET_MTB, AUTHENTICATE)));
		assertThrows(UnexpectedCardCommandException.class, () -> factory.createCard(exchanges(SELECT, GET_MTB, other)));
		assertThrows(UnexpectedCardCommandException.class, () -> factory.createCard(exchanges(AUTHENTICATE, GET_MTB, SELECT, other)));
		// a second SELECT
		assertThrows(UnexpectedCardCommandException.class, () -> factory.createCard(exchanges(SELECT, GET_MTB, AUTHENTICATE, SELECT)));
	}
}
