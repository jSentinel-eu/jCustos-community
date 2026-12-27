/**
 * Error handling of the Vaadin starter, on both paths an exception can take to the browser
 * (CWE-209): {@link eu.jsentinel.jcustos.starter.errors.JCustosErrorHandler} - the session's
 * error handler - covers errors from listeners and {@code UI.access} commands (JS-SEC-067);
 * {@link eu.jsentinel.jcustos.starter.errors.JCustosInternalErrorView} covers exceptions
 * thrown while a view is created or entered, which Vaadin's router hands to an error view
 * instead (SL213, since 00.87.00). Both show the user a reference instead of the exception and
 * log the stack trace under it. {@link eu.jsentinel.jcustos.starter.errors.JCustosAccessDeniedView}
 * answers a navigation the authorisation listener denies with 403 and a WARN line instead of a
 * server error (SL209, since 00.87.00).
 *
 * @since 00.84.00
 */
package eu.jsentinel.jcustos.starter.errors;
