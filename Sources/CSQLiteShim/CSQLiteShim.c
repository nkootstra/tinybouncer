#include "CSQLiteShim.h"

int tinybouncer_sqlite3_db_config_switch(sqlite3 *db, int option, int value, int *result) {
  if (db == 0 || result == 0 || value < -1 || value > 1) {
    return SQLITE_MISUSE;
  }
  switch (option) {
  case SQLITE_DBCONFIG_DEFENSIVE:
  case SQLITE_DBCONFIG_DQS_DDL:
  case SQLITE_DBCONFIG_DQS_DML:
  case SQLITE_DBCONFIG_TRUSTED_SCHEMA:
  case SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION:
  case SQLITE_DBCONFIG_ENABLE_TRIGGER:
  case SQLITE_DBCONFIG_ENABLE_VIEW:
    return sqlite3_db_config(db, option, value, result);
  default:
    return SQLITE_MISUSE;
  }
}
