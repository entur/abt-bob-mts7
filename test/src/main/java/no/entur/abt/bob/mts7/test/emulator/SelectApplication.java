package no.entur.abt.bob.mts7.test.emulator;

/**
 * The handler of SELECT of the application. A valid card returns the File Management Data with its application-related data, or nothing, so that the reader
 * asks for the application-related data with GET DATA (MTS7 section 4.1.1). See the package <code>select</code> for the implementations.
 */

public interface SelectApplication extends CardCommandHandler {
}
