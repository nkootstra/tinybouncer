#ifndef CSQLITESHIM_H
#define CSQLITESHIM_H

#include <sqlite3.h>

// Swift cannot call C variadic functions, so sqlite3_db_config is reached through this one
// non-variadic function. It accepts only the on/off switches the store sets:
// SQLITE_DBCONFIG_DEFENSIVE, SQLITE_DBCONFIG_DQS_DDL, SQLITE_DBCONFIG_DQS_DML,
// SQLITE_DBCONFIG_TRUSTED_SCHEMA, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION,
// SQLITE_DBCONFIG_ENABLE_TRIGGER and SQLITE_DBCONFIG_ENABLE_VIEW. Any other option returns
// SQLITE_MISUSE without calling SQLite.
//
// `value` is 1 to turn the switch on, 0 to turn it off, or -1 to leave it unchanged. On
// SQLITE_OK, `*result` holds the switch's state afterwards (0 or 1).
int tinybouncer_sqlite3_db_config_switch(sqlite3 *db, int option, int value, int *result);

#endif
