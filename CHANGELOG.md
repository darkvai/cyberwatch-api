
Monday, December 14, 2026:
    - Removed accepting notes and assigned tier from updateincident validation schema.(InputValidation)
    - fixed : F13: any request whose `Authorization` header starts with `Bearer cw_live_` skips CSRF on every route. Now crfs bypass is only on log injestion.(csrf middleware)
    - fixed : Native JSON logs lose `command_line` during normalization, so they can't trigger the PowerShell or shadow-copy rules.(log injestion service)
    - fixed : Docker health now check calls `/health` instead of only opening a TCP connection(dockerfile)
    - note : removed `./mongo-init` from dockercompose , could be used for access control on the DB.
    - fixed : app.js reads CORS from env allowing list of ORGINS.
    - 

