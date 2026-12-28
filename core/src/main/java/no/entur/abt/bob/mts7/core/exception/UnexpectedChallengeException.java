package no.entur.abt.bob.mts7.core.exception;

import no.entur.abt.bob.mts7.api.exception.ReaderMts7Exception;

/**
 * The card signed another challenge than the one which was made for this read, so the exchanges say nothing about whether the card was there: they are of
 * another read, or were made up (a problem with the reader).
 */

public class UnexpectedChallengeException extends ReaderMts7Exception {

	private static final long serialVersionUID = 1L;

	public UnexpectedChallengeException() {
		super("The challenge for internal authenticate is not the one which was made for this read");
	}

}
