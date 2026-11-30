/*
http://10.60.22.62/from-oracle
http://10.60.22.62/from-mssql
http://10.60.22.62/get-users
test
*/

// routes/foo.js
const express = require('express');
const { getMssqlPool: getRawMssqlPool } = require('../db/mssql');
const { getOraclePool: getRawOraclePool } = require('../db/oracle');
const oracledb = require('oracledb');
const { parse } = require('dotenv');
const { Client } = require('ldapts');
const jwt = require('jsonwebtoken');
// const crypto = require('crypto');

const router = express.Router();
const authenticate = require('../middleware/authenticate');

const { validateQueryParams } = require('../middleware/validator');

const API_TIMEOUT_MS = 30000; // 30 seconds

// Enforce 30-second query timeout on all MSSQL and Oracle calls in this router
async function getMssqlPool() {
    const pool = await getRawMssqlPool();
    return {
        request: (overrides = {}) => pool.request({ requestTimeout: API_TIMEOUT_MS, ...overrides })
    };
}

async function getOraclePool() {
    const pool = await getRawOraclePool();
    return {
        getConnection: async (...args) => {
            const conn = await pool.getConnection(...args);
            conn.callTimeout = API_TIMEOUT_MS;
            return conn;
        }
    };
}

// Enforce 30-second HTTP timeout on all API routes in this router
router.use((req, res, next) => {
    let timedOut = false;

    const originalStatus = res.status.bind(res);
    const originalJson = res.json.bind(res);
    const originalSend = res.send.bind(res);

    const timer = setTimeout(() => {
        if (!res.headersSent) {
            console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] failed: " + req.originalUrl + " Timeout: Request failed to complete in " + API_TIMEOUT_MS + "ms");
            originalStatus(504);
            originalJson({
                success: false,
                message: `Request timed out after ${API_TIMEOUT_MS / 1000} seconds`
            });
        }
        timedOut = true;
    }, API_TIMEOUT_MS);

    const clearTimer = () => clearTimeout(timer);
    res.on('finish', clearTimer);
    res.on('close', clearTimer);

    res.status = (...args) => (timedOut || res.headersSent ? res : originalStatus(...args));
    res.json = (...args) => (timedOut || res.headersSent ? res : originalJson(...args));
    res.send = (...args) => (timedOut || res.headersSent ? res : originalSend(...args));

    next();
});


const algorithm = 'aes-256-gcm';
const key = Buffer.from(process.env.ENCRYPTION_KEY, 'hex');
// const JWT_SECRET = process.env.JWT_SECRET || 'your_fallback_super_secret_key';



// ORACLE DATE FORMATTER
const formatter = new Intl.DateTimeFormat('en-GB', {
    day: 'numeric',
    month: 'short',
    year: 'numeric'
});

const formatOracleDate = (date) =>
    formatter.format(date).replace(/[\s,]+/g, '-').toUpperCase();
// END ORACLE DATE FORMATTER


// Reusable helper function to log login audit records safely
async function logAuditTrail(username, status) {
    let conn;
    try {
        const pool = await getOraclePool();
        conn = await pool.getConnection();

        await conn.execute(
            `INSERT INTO bma_login_audit_trail (
                username, 
                login_date, 
                status
             ) VALUES (
                :username, 
                SYSDATE, 
                :status
             )`,
            { username, status }
        );

        await conn.commit();
        console.log(`[Oracle] Login successfully audited (${status}) for user: ${username}`);
    } catch (dbErr) {
        console.error(`Oracle database auto-insert failed, skipping audit record (${status}):`, dbErr.message || dbErr);
        if (conn) {
            try { await conn.rollback(); } catch (rbErr) { console.error('Oracle rollback failed:', rbErr.message); }
        }
    } finally {
        if (conn) {
            try { await conn.close(); } catch (closeErr) { console.error('Error closing Oracle connection:', closeErr.message); }
        }
    }
}

/**
 * @openapi
 * components:
 *   securitySchemes:
 *     bearerAuth:
 *       type: http
 *       scheme: bearer
 *       bearerFormat: JWT
 *   schemas:
 *     DataListResponse:
 *       type: object
 *       properties:
 *         success:
 *           type: boolean
 *           example: true
 *         count:
 *           type: integer
 *           example: 1
 *         data:
 *           type: array
 *           items:
 *             type: object
 *     ErrorResponse:
 *       type: object
 *       properties:
 *         success:
 *           type: boolean
 *           example: false
 *         message:
 *           type: string
 *           example: Database query execution failed
 *         error:
 *           type: string
 *     OracleErrorResponse:
 *       type: object
 *       properties:
 *         error:
 *           type: string
 *           example: Oracle query failed
 * tags:
 *   - name: System
 *     description: Database connectivity and server health checks
 *   - name: Authentication
 *     description: User authentication and JWT token issuance
 *   - name: User Access
 *     description: User ACL permissions
 *   - name: Dashboard - ACK Registration
 *     description: Daily JPJ ACK registration dashboard metrics
 *   - name: Dashboard - Registration
 *     description: Yearly and monthly registration KPIs
 *   - name: Dashboard - Booking
 *     description: Monthly booking KPIs
 *   - name: Dashboard - Service & Parts
 *     description: Monthly service and parts KPIs
 *   - name: Registration
 *     description: Detailed registration breakdowns by region, outlet, model, and variant
 *   - name: Booking
 *     description: Detailed booking breakdowns by region, outlet, and model
 *   - name: Maintenance
 *     description: Vehicle model master and FMR reference data
 */

/**
 * @openapi
 * /from-mssql:
 *   get:
 *     tags:
 *       - System
 *     summary: MSSQL connection test
 *     description: Executes a lightweight test query against the MS SQL Server instance.
 *     security:
 *       - bearerAuth: []
 *     responses:
 *       200:
 *         description: Successfully retrieved data.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       400:
 *         description: Bad Request - Validation failure on query parameters.
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/from-mssql', authenticate, validateQueryParams, async (req, res) => {
    try {
        const pool = await getMssqlPool();
        const result = await pool.request().query(`SELECT TOP 1 1 as MSSQL
        FROM [DM_BRONZE].[CRKPI].[CRMDB_New_Car_Reg]`);
        //res.json(result.recordset);

        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});

/**
 * @openapi
 * /from-oracle:
 *   get:
 *     tags:
 *       - System
 *     summary: Oracle connection test
 *     description: Executes a lightweight test query against the Oracle database instance.
 *     security:
 *       - bearerAuth: []
 *     responses:
 *       200:
 *         description: Successfully retrieved data.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/from-oracle', authenticate, async (req, res) => {
    try {
        const pool = await getOraclePool();   // pool object
        const conn = await pool.getConnection();

        const result = await conn.execute(`
            select 1 as oracle from bma_configuration_master where rownum = 1
            `,
            [], // Bind variables (empty array since you don't have any)
            { outFormat: oracledb.OUT_FORMAT_OBJECT }
        );

        await conn.close();
        //res.json(result.rows);
        res.status(200).json({
            success: true,
            count: result.rows.length,
            data: result.rows
        });
    } catch (err) {
        console.error('Oracle error:', err);
        res.status(500).json({ error: err + '. Oracle query failed' });
    }
});


/**
 * @openapi
 * /login-direct:
 *   post:
 *     tags:
 *       - Authentication
 *     summary: Active Directory / LDAP Login protocol
 *     description: Authenticates a user against the corporate LDAP directory after verifying registration status in the Oracle database and returns a JWT token.
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required:
 *               - username
 *               - password
 *             properties:
 *               username:
 *                 type: string
 *                 description: The user's corporate username or email address.
 *                 example: m2 username
 *               password:
 *                 type: string
 *                 format: password
 *                 description: The user's plaintext Windows/LDAP password.
 *                 example: P@ssword123
 *     responses:
 *       200:
 *         description: Authentication successful.
 *         content:
 *           application/json:
 *             schema:
 *               type: object
 *               properties:
 *                 success:
 *                   type: boolean
 *                   example: true
 *                 message:
 *                   type: string
 *                   example: Login successful
 *                 token:
 *                   type: string
 *                   description: Signed JWT access token valid for 8 hours.
 *                 user:
 *                   type: array
 *                   items:
 *                     type: object
 *                     properties:
 *                       email:
 *                         type: string
 *                       name:
 *                         type: string
 *       400:
 *         description: Bad Request. Missing parameters.
 *         content:
 *           application/json:
 *             schema:
 *               type: object
 *               properties:
 *                 success:
 *                   type: boolean
 *                   example: false
 *                 message:
 *                   type: string
 *                   example: Username and password are required
 *       401:
 *         description: Unauthorized. Account is not registered, inactive, or LDAP credentials are invalid.
 *         content:
 *           application/json:
 *             schema:
 *               type: object
 *               properties:
 *                 success:
 *                   type: boolean
 *                   example: false
 *                 message:
 *                   type: string
 *                   example: User account not registered in PRIME GO.
 *       500:
 *         description: Internal Server Error. Database or system failure.
 *         content:
 *           application/json:
 *             schema:
 *               type: object
 *               properties:
 *                 success:
 *                   type: boolean
 *                   example: false
 *                 message:
 *                   type: string
 *                   example: Database error during user verification
 */
router.post('/login-direct', async (req, res) => {
    let { username, password } = req.body;
    let useremail = username;

    // 1. Check if username or password are empty strings
    if (!username || !password) {
        return res.status(400).json({
            success: false,
            message: 'Username and password are required'
        });
    }

    // Clean spaces and check for the domain suffix
    username = username.trim();
    const domain = '@perodua.com.my';

    if (!username.toLowerCase().endsWith(domain)) {
        useremail = `${username}${domain}`;
    }

    const pass_decrypt = password;

    //ORACLE user checking
    // --- PRE-LDAP ORACLE USER CHECK ---
    let dbCheckConn;
    try {
        const pool = await getOraclePool();
        dbCheckConn = await pool.getConnection();

        const checkResult = await dbCheckConn.execute(
            `SELECT 1
             FROM bma_users
             WHERE upper(user_email) = upper(:useremail)
             AND record_status = 'E'`,
            { useremail: useremail }
        );

        // If no rows are returned, the user is invalid or not active
        if (!checkResult.rows || checkResult.rows.length === 0) {
            console.warn(`[Oracle] Blocked login attempt: User '${username}' not found or inactive.`);

            // Log FAILED status to audit trail
            await logAuditTrail(username, 'UNREGISTERED');

            return res.status(401).json({
                success: false,
                message: 'User account not registered in PRIME GO.'
            });
        }

        console.log(`[Oracle] User '${username}' verified successfully as PRIMEGO users.`);
    } catch (dbErr) {
        console.error('Oracle database user existence check failed:', dbErr.message || dbErr);
        return res.status(500).json({
            success: false,
            message: 'Database error during user verification'
        });
    } finally {
        if (dbCheckConn) {
            try { await dbCheckConn.close(); } catch (closeErr) { console.error('Error closing Oracle connection:', closeErr.message); }
        }
    }


    //LDAP Start
    const client = new Client({
        url: 'ldap://perodua.com.my',
        imeout: 5000,          // Prevents the request from hanging forever if LDAP is down
        connectTimeout: 5000
    });
    try {
        await client.bind(useremail, pass_decrypt);
        console.log(`[LDAP] Direct LDAP login successful for: ${useremail}`);
        const ldapFilter = `(|(mail=${username})(mail=${username}@perodua.com.my)(sAMAccountName=${username}))`;


        const { searchEntries } = await client.search(
            'DC=perodua,DC=com,DC=my',
            {
                scope: 'sub',
                //filter: '(sAMAccountName=firdaus.rashid)',
                // filter: `(mail=${username})`,
                filter: ldapFilter, // 👈 Change this line to use the variable!
            }
        );

        // Close connection before sending successful response
        await client.unbind();

        // --- SUCCESSFUL LOGIN AUDIT ---
        await logAuditTrail(username, 'SUCCESS');

        // Ensure searchEntries exists and has elements
        const userObj = searchEntries && searchEntries.length > 0 ? searchEntries[0] : null;

        // Handle array vs string formats depending on your ldapts configuration
        let displayName = "User"; // fallback default

        // if (userObj) {
        //     if (Array.isArray(userObj.cn)) {
        //         displayName = userObj.cn[0]; // Take first item if it's an array
        //     } else if (typeof userObj.cn === 'string') {
        //         displayName = userObj.cn;
        //     }
        // }

        if (userObj) {
            // 1. Check 'displayName' first (This holds "Ahmad Firdaus Bin Abd Rashid")
            const nameAttribute = userObj.displayName || userObj.cn;

            if (Array.isArray(nameAttribute)) {
                displayName = nameAttribute[0]; // Take first item if it's an array
            } else if (typeof nameAttribute === 'string') {
                displayName = nameAttribute;
            }
        }

        //JWT Token assign after success LDAP
        const token = jwt.sign(
            { username },
            process.env.JWT_SECRET,
            { expiresIn: '8h' }
        );

        return res.json({
            success: true,
            message: 'Login successful',
            token,
            // user: userObj
            user: [{
                email: username,
                name: displayName // Your mobile frontend can map directly to 'name'
            }]
        });

    } catch (err) {
        console.error('Invalid credentials or LDAP connection error:', err.message || err);

        // --- FAILED LDAP LOGIN AUDIT ---
        await logAuditTrail(username, 'FAILED');

        // 5. Attempt clean unbind layout inside catch block to avoid unhandled crashes
        try {
            await client.unbind();
        } catch (unbindErr) {
            // Silently suppress if connection was already dead
        }

        return res.status(401).json({
            success: false,
            message: 'Invalid credentials',
            error: err.message || 'Unauthorized'
        });
    } /* finally {
        await client.unbind();
    } */
});


// start BMA (PRIME-GO) query


/**
 * @openapi
 * /api/user-access:
 *   get:
 *     tags:
 *       - User Access
 *     summary: Get user module access permissions
 *     description: Retrieves active ACL permissions (registration, booking, parts, service) for a user from Oracle.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: username
 *         required: false
 *         schema:
 *           type: string
 *         description: Corporate username or email address (domain part is stripped automatically).
 *         example: firdaus.rashid@perodua.com.my
 *     responses:
 *       200:
 *         description: Successfully retrieved user access rights.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Oracle database query error.
 */
router.get('/api/user-access', authenticate, async (req, res) => {
    try {

        const { username } = req.query;

        // username = 'firdaus.rashid@perodua.com.my'
        const user_name = username || '';
        const username1 = user_name.split('@')[0];


        const startTime = performance.now();
        const pool = await getOraclePool();   // pool object
        const conn = await pool.getConnection();
        const result = await conn.execute(`
select login_id as users, acl_registration, acl_booking, acl_parts, acl_service 
from bma_users
where login_id = upper(:username)
and record_status = 'E'
            `,
            {
                username: username1
            },
            { outFormat: oracledb.OUT_FORMAT_OBJECT }
        );
        await conn.close();
        const duration = (performance.now() - startTime).toFixed(2);
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/user-access Params: " + JSON.stringify(req.query));

        //res.json(result.rows);
        res.status(200).json({
            success: true,
            count: result.rows.length,
            data: result.rows
        });
    } catch (err) {
        console.error('Oracle error:', err);
        res.status(500).json({ error: err + '. Oracle query failed' });
    }
});



/**
 * @openapi
 * /api/dashboard/ack_registration:
 *   get:
 *     tags:
 *       - Dashboard - ACK Registration
 *     summary: Today's ACK registration total
 *     description: Retrieves today's total JPJ EDAFTAR ACK registration count from the Oracle database.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: string
 *           default: '05'
 *         description: Optional month parameter.
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: string
 *           default: '2025'
 *         description: Optional year parameter.
 *     responses:
 *       200:
 *         description: Successfully retrieved ACK registration count.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Oracle database connection or query error.
 */
router.get('/api/dashboard/ack_registration', authenticate, async (req, res) => {
    try {

        const { month, year } = req.query;

        const parsedMonth = month || '05';
        const parsedYear = year || '2025';

        const startTime = performance.now();
        const pool = await getOraclePool();   // pool object
        const conn = await pool.getConnection();
        const result = await conn.execute(`
SELECT 
    NVL(MAX(status), 'ACK') AS status,
    NVL(SUM(TO_NUMBER(doc_total)), 0) AS amount
FROM vsales.SNDSV_JPJ_MONITORING
WHERE doc_type = 'EDAFTAR'
  AND status = 'ACK'
  AND created_date >= TRUNC(SYSDATE)
  AND created_date < TRUNC(SYSDATE) + 1
            `,
            [],
            { outFormat: oracledb.OUT_FORMAT_OBJECT }
        );
        await conn.close();
        const duration = (performance.now() - startTime).toFixed(2);
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/dashboard/ack_registration  Params: " + JSON.stringify(req.query));

        //res.json(result.rows);
        res.status(200).json({
            success: true,
            count: result.rows.length,
            data: result.rows
        });
    } catch (err) {
        console.error('Oracle error:', err);
        res.status(500).json({ error: err + '. Oracle query failed' });
    }
});

/**
 * @openapi
 * /api/dashboard/ack_registration_temp:
 *   get:
 *     tags:
 *       - Dashboard - ACK Registration
 *     summary: Temporary ACK registration total
 *     description: Retrieves configured ACK EDAFTAR count from the Oracle bma_configuration_master table.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: string
 *           default: '05'
 *         description: Optional month parameter.
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: string
 *           default: '2025'
 *         description: Optional year parameter.
 *     responses:
 *       200:
 *         description: Successfully retrieved ACK registration count.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Oracle database query error.
 */
router.get('/api/dashboard/ack_registration_temp', authenticate, async (req, res) => {
    try {

        const { month, year } = req.query;

        const parsedMonth = month || '05';
        const parsedYear = year || '2025';


        const startTime = performance.now();
        const pool = await getOraclePool();   // pool object
        const conn = await pool.getConnection();
        const result = await conn.execute(`
SELECT 'ACK' as STATUS, to_number(sectionvalue) as AMOUNT
FROM bma_configuration_master
WHERE configtype = 'ACK_EDAFTA'
and sectionname = 'ACK_EDAFTAR'
and recordstatus = 'E'
            `,
            [],
            { outFormat: oracledb.OUT_FORMAT_OBJECT }
        );
        await conn.close();
        const duration = (performance.now() - startTime).toFixed(2);
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/dashboard/ack_registration_temp  Params: " + JSON.stringify(req.query));

        //res.json(result.rows);
        res.status(200).json({
            success: true,
            count: result.rows.length,
            data: result.rows
        });
    } catch (err) {
        console.error('Oracle error:', err);
        res.status(500).json({ error: err + '. Oracle query failed' });
    }
});


/**
 * @openapi
 * /api/dashboard/ack_registration_outlet_list:
 *   get:
 *     tags:
 *       - Dashboard - ACK Registration
 *     summary: Today's ACK registration chassis list
 *     description: Retrieves today's JPJ ACK transaction records with chassis number, sales center code, FMR ID, and status from Oracle.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: string
 *           default: '05'
 *         description: Optional month parameter.
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: string
 *           default: '2025'
 *         description: Optional year parameter.
 *     responses:
 *       200:
 *         description: Successfully retrieved ACK transaction list.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Oracle database query error.
 */
router.get('/api/dashboard/ack_registration_outlet_list', authenticate, async (req, res) => {
    try {

        const { month, year } = req.query;

        const parsedMonth = month || '05';
        const parsedYear = year || '2025';


        const startTime = performance.now();
        const pool = await getOraclePool();   // pool object
        const conn = await pool.getConnection();
        const result = await conn.execute(`
select  a.chassis_no ,a.sales_center_code,b.fmr_id,a.jpj_status
from vsales.sndsv_jpj_transactions a, dna.sndsd_vehicles b
where a.jpj_status = 'ACK'
and a.chassis_no = b.chassis_number
and a.creation_date >= trunc(sysdate)
and a.creation_date < trunc(sysdate) + 1
--and a.sales_center_code = ''
and a.indicator = '0'
            `,
            [],
            { outFormat: oracledb.OUT_FORMAT_OBJECT }
        );
        await conn.close();
        const duration = (performance.now() - startTime).toFixed(2);
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/dashboard/ack_registration_temp  Params: " + JSON.stringify(req.query));

        //res.json(result.rows);
        res.status(200).json({
            success: true,
            count: result.rows.length,
            data: result.rows
        });
    } catch (err) {
        console.error('Oracle error:', err);
        res.status(500).json({ error: err + '. Oracle query failed' });
    }
});


/**
 * @openapi
 * /api/dashboard/ack_registration_region:
 *   get:
 *     tags:
 *       - Dashboard - ACK Registration
 *     summary: Today's ACK registration count by region
 *     description: Retrieves today's JPJ ACK registration totals grouped by active outlet region from Oracle.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: string
 *           default: '05'
 *         description: Optional month parameter.
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: string
 *           default: '2025'
 *         description: Optional year parameter.
 *     responses:
 *       200:
 *         description: Successfully retrieved regional ACK counts.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Oracle database query error.
 */
router.get('/api/dashboard/ack_registration_region', authenticate, async (req, res) => {
    try {

        const { month, year } = req.query;

        const parsedMonth = month || '05';
        const parsedYear = year || '2025';


        const startTime = performance.now();
        const pool = await getOraclePool();   // pool object
        const conn = await pool.getConnection();
        const result = await conn.execute(`
select  'ACK' as status, outl.region, outl.region_2, count(*) as total_ack
from vsales.sndsv_jpj_transactions jpj, dna.sndsd_vehicles veh, bma_outlet_type outl, dna.sndsd_family_model_colors a, dna.sndsd_vehicle_colors b, dna.sndsd_family_models c, dna.sndsd_vehicle_family_groups d, dna.sndsd_vehicle_families e
where jpj.jpj_status = 'ACK'
and jpj.chassis_no = veh.chassis_number
and jpj.creation_date >= trunc(sysdate)
and jpj.creation_date < trunc(sysdate) + 1
and jpj.indicator = '0'
and jpj.sales_center_code = outl.sls_code
and outl.outlet_active = 'Active'
--and jpj.sales_center_code = :outletcode
AND veh.fmr_id = a.id
AND a.vcl_code = b.vcl_code
AND a.fml_id = c.id
AND e.vfp_id = d.id
AND c.vfy_id = e.id 
group by outl.region, outl.region_2
            `,
            [],
            { outFormat: oracledb.OUT_FORMAT_OBJECT }
        );
        await conn.close();
        const duration = (performance.now() - startTime).toFixed(2);
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/dashboard/ack_registration_temp  Params: " + JSON.stringify(req.query));

        //res.json(result.rows);
        res.status(200).json({
            success: true,
            count: result.rows.length,
            data: result.rows
        });
    } catch (err) {
        console.error('Oracle error:', err);
        res.status(500).json({ error: err + '. Oracle query failed' });
    }
});

/**
 * @openapi
 * /api/dashboard/ack_registration_outlet:
 *   get:
 *     tags:
 *       - Dashboard - ACK Registration
 *     summary: Today's ACK registration by outlet and model
 *     description: Retrieves today's JPJ ACK registration counts grouped by vehicle model for a specific outlet code from Oracle.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: outletcode
 *         required: false
 *         schema:
 *           type: string
 *           default: '121178'
 *         description: Sales center / outlet code.
 *     responses:
 *       200:
 *         description: Successfully retrieved outlet ACK counts by model.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Oracle database query error.
 */
router.get('/api/dashboard/ack_registration_outlet', authenticate, async (req, res) => {
    try {

        const { outletcode } = req.query;

        const outletCode = outletcode || '121178';


        const startTime = performance.now();
        const pool = await getOraclePool();   // pool object
        const conn = await pool.getConnection();
        const result = await conn.execute(`
select  jpj.sales_center_code as outlet_code, REGEXP_REPLACE(d.description, '^PERODUA \s*|\s* \\(NEW\\)$', '', 1, 0, 'i') AS MODEL, count(*) as TOTAL_ACK
from vsales.sndsv_jpj_transactions jpj, dna.sndsd_vehicles veh, dna.sndsd_family_model_colors a, dna.sndsd_vehicle_colors b, dna.sndsd_family_models c, dna.sndsd_vehicle_family_groups d, dna.sndsd_vehicle_families e 
where jpj.jpj_status = 'ACK'
and jpj.chassis_no = veh.chassis_number
and jpj.creation_date >= trunc(sysdate)
and jpj.creation_date < trunc(sysdate) + 1
and jpj.indicator = '0'
and jpj.sales_center_code = :outletcode
AND veh.fmr_id = a.id
AND a.vcl_code = b.vcl_code
AND a.fml_id = c.id
AND e.vfp_id = d.id
AND c.vfy_id = e.id 
GROUP BY jpj.sales_center_code, REGEXP_REPLACE(d.description, '^PERODUA \s*|\s* \\(NEW\\)$', '', 1, 0, 'i')
            `,
            {
                outletcode: outletCode
            },
            { outFormat: oracledb.OUT_FORMAT_OBJECT }
        );
        await conn.close();
        const duration = (performance.now() - startTime).toFixed(2);
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/dashboard/ack_registration_outlet  Params: " + JSON.stringify(req.query));

        //res.json(result.rows);
        res.status(200).json({
            success: true,
            count: result.rows.length,
            data: result.rows
        });
    } catch (err) {
        console.error('Oracle error:', err);
        res.status(500).json({ error: err + '. Oracle query failed' });
    }
});



/**
 * @openapi
 * /api/dashboard/ack_registration_model:
 *   get:
 *     tags:
 *       - Dashboard - ACK Registration
 *     summary: Today's ACK registration by model
 *     description: Retrieves today's JPJ ACK registration totals grouped by vehicle model across all outlets from Oracle.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: outletcode
 *         required: false
 *         schema:
 *           type: string
 *           default: '121178'
 *         description: Optional outlet code parameter.
 *     responses:
 *       200:
 *         description: Successfully retrieved ACK counts by model.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Oracle database query error.
 */
router.get('/api/dashboard/ack_registration_model', authenticate, async (req, res) => {
    try {

        const { outletcode } = req.query;

        const outletCode = outletcode || '121178';


        const startTime = performance.now();
        const pool = await getOraclePool();   // pool object
        const conn = await pool.getConnection();
        const result = await conn.execute(`
select  REGEXP_REPLACE(d.description, '^PERODUA \s*|\s* \\(NEW\\)$', '', 1, 0, 'i') AS MODEL, count(*) as TOTAL_ACK
from sndsv_jpj_transactions jpj, sndsd_vehicles veh, sndsd_family_model_colors a, sndsd_vehicle_colors b, sndsd_family_models c, sndsd_vehicle_family_groups d, sndsd_vehicle_families e 
where jpj.jpj_status = 'ACK'
and jpj.chassis_no = veh.chassis_number
and jpj.creation_date >= trunc(sysdate)
and jpj.creation_date < trunc(sysdate) + 1
and jpj.indicator = '0'
--and jpj.sales_center_code = :outletcode
AND veh.fmr_id = a.id
AND a.vcl_code = b.vcl_code
AND a.fml_id = c.id
AND e.vfp_id = d.id
AND c.vfy_id = e.id 
GROUP BY REGEXP_REPLACE(d.description, '^PERODUA \s*|\s* \\(NEW\\)$', '', 1, 0, 'i')
            `,
            [],
            { outFormat: oracledb.OUT_FORMAT_OBJECT }
        );
        await conn.close();
        const duration = (performance.now() - startTime).toFixed(2);
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/dashboard/ack_registration_model  Params: " + JSON.stringify(req.query));

        //res.json(result.rows);
        res.status(200).json({
            success: true,
            count: result.rows.length,
            data: result.rows
        });
    } catch (err) {
        console.error('Oracle error:', err);
        res.status(500).json({ error: err + '. Oracle query failed' });
    }
});


/**
 * @openapi
 * /api/dashboard/ack_registration_model_outlet:
 *   get:
 *     tags:
 *       - Dashboard - ACK Registration
 *     summary: Today's ACK registration by model for an outlet
 *     description: Retrieves today's JPJ ACK registration totals grouped by model for a specified sales center code from Oracle.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: outletcode
 *         required: false
 *         schema:
 *           type: string
 *           default: '121178'
 *         description: Sales center / outlet code.
 *     responses:
 *       200:
 *         description: Successfully retrieved ACK counts by model for the outlet.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Oracle database query error.
 */
router.get('/api/dashboard/ack_registration_model_outlet', authenticate, async (req, res) => {
    try {

        const { outletcode } = req.query;

        const outletCode = outletcode || '121178';


        const startTime = performance.now();
        const pool = await getOraclePool();   // pool object
        const conn = await pool.getConnection();
        const result = await conn.execute(`
select  jpj.sales_center_code as outlet_code, REGEXP_REPLACE(d.description, '^PERODUA \s*|\s* \\(NEW\\)$', '', 1, 0, 'i') AS MODEL, count(*) as TOTAL_ACK
from sndsv_jpj_transactions jpj, sndsd_vehicles veh, sndsd_family_model_colors a, sndsd_vehicle_colors b, sndsd_family_models c, sndsd_vehicle_family_groups d, sndsd_vehicle_families e 
where jpj.jpj_status = 'ACK'
and jpj.chassis_no = veh.chassis_number
and jpj.creation_date >= trunc(sysdate)
and jpj.creation_date < trunc(sysdate) + 1
and jpj.indicator = '0'
and jpj.sales_center_code = :outletcode
AND veh.fmr_id = a.id
AND a.vcl_code = b.vcl_code
AND a.fml_id = c.id
AND e.vfp_id = d.id
AND c.vfy_id = e.id 
GROUP BY jpj.sales_center_code, REGEXP_REPLACE(d.description, '^PERODUA \s*|\s* \\(NEW\\)$', '', 1, 0, 'i')
            `,
            {
                outletcode: outletCode,
            },
            { outFormat: oracledb.OUT_FORMAT_OBJECT }
        );
        await conn.close();
        const duration = (performance.now() - startTime).toFixed(2);
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/dashboard/ack_registration_model  Params: " + JSON.stringify(req.query));

        //res.json(result.rows);
        res.status(200).json({
            success: true,
            count: result.rows.length,
            data: result.rows
        });
    } catch (err) {
        console.error('Oracle error:', err);
        res.status(500).json({ error: err + '. Oracle query failed' });
    }
});


/**
 * @openapi
 * /api/dashboard/ack_registration_list_outlet:
 *   get:
 *     tags:
 *       - Dashboard - ACK Registration
 *     summary: Today's ACK registration count by outlet
 *     description: Retrieves today's JPJ ACK registration totals grouped by sales center code from Oracle.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: outletcode
 *         required: false
 *         schema:
 *           type: string
 *           default: '121178'
 *         description: Optional outlet code parameter.
 *     responses:
 *       200:
 *         description: Successfully retrieved ACK counts grouped by outlet.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Oracle database query error.
 */
router.get('/api/dashboard/ack_registration_list_outlet', authenticate, async (req, res) => {
    try {

        const { outletcode } = req.query;

        const outletCode = outletcode || '121178';


        const startTime = performance.now();
        const pool = await getOraclePool();   // pool object
        const conn = await pool.getConnection();
        const result = await conn.execute(`
select  jpj.sales_center_code as outlet_code, count(*) as total_ack
from vsales.sndsv_jpj_transactions jpj, dna.sndsd_vehicles veh, dna.sndsd_family_model_colors a, dna.sndsd_vehicle_colors b, dna.sndsd_family_models c, dna.sndsd_vehicle_family_groups d, dna.sndsd_vehicle_families e 
where jpj.jpj_status = 'ACK'
and jpj.chassis_no = veh.chassis_number
and jpj.creation_date >= trunc(sysdate)
and jpj.creation_date < trunc(sysdate) + 1
and jpj.indicator = '0'
--and jpj.sales_center_code = :outletcode
AND veh.fmr_id = a.id
AND a.vcl_code = b.vcl_code
AND a.fml_id = c.id
AND e.vfp_id = d.id
AND c.vfy_id = e.id 
GROUP BY jpj.sales_center_code
            `,
            // {
            //     outletcode: outletCode
            // },
            [],
            { outFormat: oracledb.OUT_FORMAT_OBJECT }
        );
        await conn.close();
        const duration = (performance.now() - startTime).toFixed(2);
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/dashboard/ack_registration_list_outlet  Params: " + JSON.stringify(req.query));

        //res.json(result.rows);
        res.status(200).json({
            success: true,
            count: result.rows.length,
            data: result.rows
        });
    } catch (err) {
        console.error('Oracle error:', err);
        res.status(500).json({ error: err + '. Oracle query failed' });
    }
});


/**
 * @openapi
 * /api/dashboard/year_regActual:
 *   get:
 *     tags:
 *       - Dashboard - Registration
 *     summary: Registration - Yearly Actual
 *     description: Retrieves the total actual new car registration count for a given year from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *     responses:
 *       200:
 *         description: Successfully retrieved yearly actual registration count.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/dashboard/year_regActual', authenticate, async (req, res) => {

    const { year } = req.query;
    const parsedYear = year || '2025';

    try {
        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().input('yearParam', parseInt(parsedYear)).query(`SELECT COUNT(*) as 'total_reg_year'
    FROM [DM_BRONZE].[CRKPI].[CRMDB_New_Car_Reg]
    WHERE YEAR(REG_DATE) = @yearParam`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2);

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/dashboard/year_regActual  Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] failed: /api/dashboard/year_regActual " + err.message);
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});


/**
 * @openapi
 * /api/dashboard/year_regTarget_2:
 *   get:
 *     tags:
 *       - Dashboard - Registration
 *     summary: Registration - Yearly Target (MSSQL)
 *     description: Retrieves the yearly new car registration target sum from MS SQL FlatFile_Target.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *     responses:
 *       200:
 *         description: Successfully retrieved yearly registration target.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/dashboard/year_regTarget_2', authenticate, async (req, res) => {

    const { year } = req.query;
    const parsedYear = year || '2025';

    try {
        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().input('yearParam', parseInt(parsedYear)).query(`SELECT SUM(Target) as 'TARGET_REG_YEAR'
    FROM [DM_BRONZE].[CRKPI].[FlatFile_Target]
    WHERE  YEAR = @yearParam
    AND Parameter = 'New Car Reg'`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2);

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/dashboard/year_regTarget  Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});

/**
 * @openapi
 * /api/dashboard/year_regTarget:
 *   get:
 *     tags:
 *       - Dashboard - Registration
 *     summary: Registration - Yearly Target
 *     description: Retrieves the configured yearly registration target for a given year from Oracle bma_configuration_master.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: string
 *           default: '2025'
 *         description: Target year (YYYY).
 *     responses:
 *       200:
 *         description: Successfully retrieved yearly registration target.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Oracle database connection or query error.
 */
router.get('/api/dashboard/year_regTarget', authenticate, async (req, res) => {
    try {

        const { year } = req.query;
        const parsedYear = year || '2025';


        const startTime = performance.now();
        const pool = await getOraclePool();   // pool object
        const conn = await pool.getConnection();
        const result = await conn.execute(`
SELECT to_number(sectionvalue) as target_reg_year
FROM bma_configuration_master
WHERE configtype = 'YRLY_TARGT'
and sectionname = 'YEAR_REG_TARGET'
and recordstatus = 'E'
and attr1 = :year
            `,
            {
                year: parsedYear
            },
            { outFormat: oracledb.OUT_FORMAT_OBJECT }
        );
        await conn.close();
        const duration = (performance.now() - startTime).toFixed(2);
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/dashboard/ack_registration  Params: " + JSON.stringify(req.query));

        //res.json(result.rows);
        res.status(200).json({
            success: true,
            count: result.rows.length,
            data: result.rows
        });
    } catch (err) {
        console.error('Oracle error:', err);
        res.status(500).json({ error: err + '. Oracle query failed' });
    }
});


/**
 * @openapi
 * /api/dashboard/mnt_regActual:
 *   get:
 *     tags:
 *       - Dashboard - Registration
 *     summary: Registration - Monthly Actual
 *     description: Retrieves total actual new car registrations for a given month and year (excluding today) from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *     responses:
 *       200:
 *         description: Successfully retrieved monthly actual registration count.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/dashboard/mnt_regActual', authenticate, async (req, res) => {
    try {

        // 1. Get query parameters from the request URL
        const { month, year } = req.query;

        const parsedMonth = parseInt(month, 10) || '05';
        const parsedYear = parseInt(year, 10) || '2025';

        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().input('monthParam', parseInt(parsedMonth))
            .input('yearParam', parseInt(parsedYear)).query(`SELECT COUNT(*) as 'total_reg_month'
    --FROM [DM_BRONZE].[CRKPI].[CRMDB_New_Car_Reg]
    FROM [DM_SILVER].[CRKPI].[New_Car_Reg]
    WHERE MONTH(REG_DATE) = @monthParam
      AND YEAR(REG_DATE) = @yearParam
      AND REG_DATE < CAST(GETDATE() AS DATE)   -- exclude today
      `);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2);


        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/dashboard/mnt_regActual  Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] failed: /api/dashboard/mnt_regActual " + err.message);
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});


/**
 * @openapi
 * /api/dashboard/mnt_regTarget:
 *   get:
 *     tags:
 *       - Dashboard - Registration
 *     summary: Registration - Monthly Target
 *     description: Retrieves total monthly new car registration target for a given month and year from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *     responses:
 *       200:
 *         description: Successfully retrieved monthly registration target.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/dashboard/mnt_regTarget', authenticate, async (req, res) => {
    try {
        const { month, year } = req.query;

        // Fallback defaults if parameters are missing from the URL call
        // const queryMonth = month || '05';
        // const queryYear = year || '2025';
        const parsedMonth = parseInt(month, 10) || '05';
        const parsedYear = parseInt(year, 10) || '2025';

        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().input('monthParam', parseInt(parsedMonth))
            .input('yearParam', parseInt(parsedYear)).query(`SELECT ISNULL(SUM(Target), 0) as 'target_reg_month'
FROM [DM_BRONZE].[CRKPI].[FlatFile_Target]
WHERE YEAR = @yearParam
  AND MONTH = @monthParam
  --AND REGION = 'C1'
  AND Parameter = 'New Car Reg'`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2)

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/dashboard/mnt_regTarget Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});


/**
 * @openapi
 * /api/dashboard/mnt_bookActual:
 *   get:
 *     tags:
 *       - Dashboard - Booking
 *     summary: Booking - Monthly Actual (static snapshot)
 *     description: Retrieves monthly actual booking count from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     responses:
 *       200:
 *         description: Successfully retrieved monthly actual booking count.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/dashboard/mnt_bookActual', authenticate, async (req, res) => {
    try {
        const pool = await getMssqlPool();
        const result = await pool.request().query(`SELECT COUNT(*) as 'total_book_month'
    FROM [DM_BRONZE].[CRKPI].[CRMDB_New_Car_Reg]
    WHERE MONTH(REG_DATE) = '05'
      AND YEAR(REG_DATE) = '2025'`);
        //res.json(result.recordset);

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success: /api/dashboard/mnt_bookActual");
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});


/**
 * @openapi
 * /api/dashboard/mnt_bookTarget:
 *   get:
 *     tags:
 *       - Dashboard - Booking
 *     summary: Booking - Monthly Target (static snapshot)
 *     description: Retrieves monthly booking target from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     responses:
 *       200:
 *         description: Successfully retrieved monthly booking target.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/dashboard/mnt_bookTarget', authenticate, async (req, res) => {
    try {
        const pool = await getMssqlPool();
        const result = await pool.request().query(`SELECT SUM(Target) as 'target_book_month'
    FROM [DM_BRONZE].[CRKPI].[FlatFile_Target]
    WHERE  YEAR = '2025'
    AND MONTH = '5'
    --AND REGION = 'C1'
    AND Parameter = 'New Car Reg'`);
        //res.json(result.recordset);

        // console.log(`[] success: /api/dashboard/mnt_bookTarget`);
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success: /api/dashboard/mnt_bookTarget");
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});


/**
 * @openapi
 * /api/dashboard/mnt_serviceActual:
 *   get:
 *     tags:
 *       - Dashboard - Service & Parts
 *     summary: Service - Monthly Actual
 *     description: Retrieves monthly service actual count from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     responses:
 *       200:
 *         description: Successfully retrieved monthly service actual count.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/dashboard/mnt_serviceActual', authenticate, async (req, res) => {
    try {
        const pool = await getMssqlPool();
        const result = await pool.request().query(`SELECT COUNT(*) as 'total_reg_month'
    FROM [DM_BRONZE].[CRKPI].[CRMDB_New_Car_Reg]
    WHERE MONTH(REG_DATE) = '05'
      AND YEAR(REG_DATE) = '2025'`);
        //res.json(result.recordset);

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success: /api/dashboard/mnt_serviceActual");
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});


/**
 * @openapi
 * /api/dashboard/mnt_serviceTarget:
 *   get:
 *     tags:
 *       - Dashboard - Service & Parts
 *     summary: Service - Monthly Target
 *     description: Retrieves monthly service target from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     responses:
 *       200:
 *         description: Successfully retrieved monthly service target.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/dashboard/mnt_serviceTarget', authenticate, async (req, res) => {
    try {
        const pool = await getMssqlPool();
        const result = await pool.request().query(`SELECT SUM(Target) as 'target_reg_month'
    FROM [DM_BRONZE].[CRKPI].[FlatFile_Target]
    WHERE  YEAR = '2025'
    AND MONTH = '5'
    --AND REGION = 'C1'
    AND Parameter = 'New Car Reg'`);
        //res.json(result.recordset);

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success: /api/dashboard/mnt_serviceTarget");
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});


/**
 * @openapi
 * /api/dashboard/mnt_partActual:
 *   get:
 *     tags:
 *       - Dashboard - Service & Parts
 *     summary: Parts - Monthly Actual
 *     description: Retrieves monthly parts actual count from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     responses:
 *       200:
 *         description: Successfully retrieved monthly parts actual count.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/dashboard/mnt_partActual', authenticate, async (req, res) => {
    try {
        const pool = await getMssqlPool();
        const result = await pool.request().query(`SELECT COUNT(*) as 'total_reg_month'
    FROM [DM_BRONZE].[CRKPI].[CRMDB_New_Car_Reg]
    WHERE MONTH(REG_DATE) = '05'
      AND YEAR(REG_DATE) = '2025'`);
        //res.json(result.recordset);

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success: /api/dashboard/mnt_partActual");
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});


/**
 * @openapi
 * /api/dashboard/mnt_partTarget:
 *   get:
 *     tags:
 *       - Dashboard - Service & Parts
 *     summary: Parts - Monthly Target
 *     description: Retrieves monthly parts target from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     responses:
 *       200:
 *         description: Successfully retrieved monthly parts target.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/dashboard/mnt_partTarget', authenticate, async (req, res) => {
    try {
        const pool = await getMssqlPool();
        const result = await pool.request().query(`SELECT SUM(Target) as 'target_reg_month'
    FROM [DM_BRONZE].[CRKPI].[FlatFile_Target]
    WHERE  YEAR = '2025'
    AND MONTH = '5'
    --AND REGION = 'C1'
    AND Parameter = 'New Car Reg'`);
        //res.json(result.recordset);

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success: /api/dashboard/mnt_partTarget");
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});


/**
 * @openapi
 * /api/registration/mnt_listActual:
 *   get:
 *     tags:
 *       - Registration
 *     summary: Monthly registration actual vs target by region
 *     description: Retrieves monthly actual and target new car registrations grouped by region with achievement percentages from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *     responses:
 *       200:
 *         description: Successfully retrieved regional registration performance.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       400:
 *         description: Bad Request - Validation failure on query parameters.
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
// List actual monthly registration by month
router.get('/api/registration/mnt_listActual', authenticate, validateQueryParams, async (req, res) => {
    try {
        const { month, year } = req.query;

        const parsedMonth = parseInt(month, 10) || '05';
        const parsedYear = parseInt(year, 10) || '2025';

        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().input('monthParam', parseInt(parsedMonth))
            .input('yearParam', parseInt(parsedYear)).query(`
WITH TargetData AS (
    SELECT 
        OTL2.Region_2 AS [REGION],
        SUM(TRY_CAST(TR2.Target AS INT)) AS TARGET_REG_COUNT
    FROM DM_BRONZE.crkpi.FlatFile_Target TR2 
    JOIN DM_GOLD.crkpi.OUTLET_TYPE OTL2 
        ON TR2.[Outlet Code] = OTL2.SLS_CODE 
    WHERE TR2.Parameter = 'New Car Reg' 
      AND TR2.Month = @monthParam 
      AND TR2.Year = @yearParam
    GROUP BY OTL2.Region_2
),
ActualData AS (
    SELECT 
        OTL2.Region_2 AS [REGION],
        COUNT(*) AS ACTUAL_REG_COUNT
    FROM DM_BRONZE.CRKPI.CRMDB_New_Car_Reg AC2
    JOIN DM_GOLD.crkpi.OUTLET_TYPE OTL2 
        ON AC2.SALES_CENTER_CODE = OTL2.SLS_CODE 
    WHERE MONTH(AC2.REG_DATE) = @monthParam
      AND YEAR(AC2.REG_DATE) = @yearParam
    GROUP BY OTL2.Region_2
)
SELECT 
    ISNULL(t.[REGION], a.[REGION]) AS [REGION],
    
    -- New Descriptive Region Column (Added FMD label map)
    CASE ISNULL(t.[REGION], a.[REGION])
        WHEN 'C1'  THEN 'Central 1'
        WHEN 'C2'  THEN 'Central 2'
        WHEN 'EC1' THEN 'East Coast 1'
        WHEN 'EC2' THEN 'East Coast 2'
        WHEN 'EM'  THEN 'East Malaysia'
        WHEN 'N'   THEN 'Northern'
        WHEN 'S'   THEN 'Southern'
        WHEN 'FMD' THEN 'FMD' -- Maps code to descriptive name
        ELSE ISNULL(t.[REGION], a.[REGION]) 
    END AS REGION_NAME,

    ISNULL(t.TARGET_REG_COUNT, 0) AS TARGET_REG_COUNT,
    ISNULL(a.ACTUAL_REG_COUNT, 0) AS ACTUAL_REG_COUNT,
    
    -- 1. No Decimal Places (rounded to nearest integer)
    CASE 
        WHEN ISNULL(t.TARGET_REG_COUNT, 0) = 0 THEN 0
        ELSE CAST(ROUND((ISNULL(a.ACTUAL_REG_COUNT, 0) * 100.0) / t.TARGET_REG_COUNT, 0) AS INT)
    END AS REG_PCTG,

    -- 2. One Decimal Place
    CASE 
        WHEN ISNULL(t.TARGET_REG_COUNT, 0) = 0 THEN 0.0
        ELSE CAST((ISNULL(a.ACTUAL_REG_COUNT, 0) * 100.0) / t.TARGET_REG_COUNT AS DECIMAL(10,1))
    END AS REG_PCTG_1,

    -- 3. Two Decimal Places
    CASE 
        WHEN ISNULL(t.TARGET_REG_COUNT, 0) = 0 THEN 0.00
        ELSE CAST((ISNULL(a.ACTUAL_REG_COUNT, 0) * 100.0) / t.TARGET_REG_COUNT AS DECIMAL(10,2))
    END AS REG_PCTG_2

FROM TargetData t
FULL OUTER JOIN ActualData a 
    ON t.[REGION] = a.[REGION]

-- Custom Sorting Rule
ORDER BY 
    CASE WHEN ISNULL(t.[REGION], a.[REGION]) = 'FMD' THEN 1 ELSE 0 END ASC, 
    ISNULL(t.[REGION], a.[REGION]) ASC;
`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2);

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/registration/mnt_listActual  Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});


/**
 * @openapi
 * /api/registration/mnt_listActualModel:
 *   get:
 *     tags:
 *       - Registration
 *     summary: Monthly registration actual vs target by model
 *     description: Retrieves monthly actual and target new car registrations grouped by vehicle model with achievement percentages from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *     responses:
 *       200:
 *         description: Successfully retrieved model registration performance.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
// List actual monthly registration by month (Model)
router.get('/api/registration/mnt_listActualModel', authenticate, async (req, res) => {
    try {
        const { month, year } = req.query;

        const parsedMonth = parseInt(month, 10) || '05';
        const parsedYear = parseInt(year, 10) || '2025';

        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().input('monthParam', parseInt(parsedMonth))
            .input('yearParam', parseInt(parsedYear)).query(`
WITH TargetSummary AS (
    -- Step 1: Sum up targets per model first
    SELECT 
        Model,
        SUM(TRY_CAST(Target AS INT)) AS TARGET_REG_COUNT
    FROM [DM_BRONZE].[CRKPI].[FlatFile_Target]
    WHERE Parameter = 'New Car Reg'
      AND Year = @yearParam
      AND Month = @monthParam
      --AND Model <> 'AXIA E'
    GROUP BY Model
),
RegistrationSummary AS (
    -- Step 2: Get total actual registrations per model using a clean JOIN condition
    SELECT 
        t.Model,
        COUNT(*) AS ACTUAL_REG_COUNT
    FROM (
        SELECT DISTINCT Model 
        FROM [DM_BRONZE].[CRKPI].[FlatFile_Target] 
        WHERE Parameter = 'New Car Reg' AND Year = 2025 AND Month = 5 
        --AND Model <> 'AXIA E'
    ) t
    INNER JOIN [DM_BRONZE].[CRKPI].[CRMDB_New_Car_Reg] r
        ON r.JPJ_MODEL_DESCRIPTION LIKE '%' + t.Model + '%'
    WHERE MONTH(r.REG_DATE) = @monthParam
      AND YEAR(r.REG_DATE) = @yearParam
      --AND r.JPJ_MODEL_DESCRIPTION <> 'AXIA - 1000 E (MANUAL)'
    GROUP BY t.Model
)
-- Step 3: Combine everything and calculate all required percentages safely
SELECT 
    t.Model,
    ISNULL(r.ACTUAL_REG_COUNT, 0) AS ACTUAL_REG_COUNT,
    ISNULL(t.TARGET_REG_COUNT, 0) AS TARGET_REG_COUNT,

    -- 1. No Decimal Places (rounded to nearest integer)
    CASE 
        WHEN ISNULL(t.TARGET_REG_COUNT, 0) = 0 THEN 0
        ELSE CAST(ROUND((ISNULL(r.ACTUAL_REG_COUNT, 0) * 100.0) / t.TARGET_REG_COUNT, 0) AS INT)
    END AS REG_PCTG,

    -- 2. One Decimal Place
    CASE 
        WHEN ISNULL(t.TARGET_REG_COUNT, 0) = 0 THEN 0.0
        ELSE CAST((ISNULL(r.ACTUAL_REG_COUNT, 0) * 100.0) / t.TARGET_REG_COUNT AS DECIMAL(10,1))
    END AS REG_PCTG_1,

    -- 3. Two Decimal Places
    CASE 
        WHEN ISNULL(t.TARGET_REG_COUNT, 0) = 0 THEN 0.00
        ELSE CAST((ISNULL(r.ACTUAL_REG_COUNT, 0) * 100.0) / t.TARGET_REG_COUNT AS DECIMAL(10,2))
    END AS REG_PCTG2

FROM TargetSummary t
LEFT JOIN RegistrationSummary r ON t.Model = r.Model
ORDER BY ACTUAL_REG_COUNT DESC;
`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2);

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/registration/mnt_listActualModel  Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});


/**
 * @openapi
 * /api/registration/month/model/list_actual:
 *   get:
 *     tags:
 *       - Registration
 *     summary: Monthly actual registrations by model
 *     description: Retrieves monthly actual registration counts grouped by model prefix (excluding today) from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *     responses:
 *       200:
 *         description: Successfully retrieved monthly actual registrations by model.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
// NEW - 2/10/2026
router.get('/api/registration/month/model/list_actual', authenticate, async (req, res) => {
    try {
        const { month, year } = req.query;

        const parsedMonth = parseInt(month, 10) || '05';
        const parsedYear = parseInt(year, 10) || '2025';

        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().input('monthParam', parseInt(parsedMonth))
            .input('yearParam', parseInt(parsedYear)).query(`
SELECT
    LEFT(JPJ_MODEL_DESCRIPTION, CHARINDEX(' - ', JPJ_MODEL_DESCRIPTION) - 1) AS MODEL,
    COUNT(*) AS TOTAL,
    YEAR(REG_DATE) AS [YEAR],
    MONTH(REG_DATE) AS [MONTH]
FROM [DM_BRONZE].[CRKPI].[CRMDB_New_Car_Reg]
WHERE MONTH(REG_DATE) = @monthParam
  AND YEAR(REG_DATE) = @yearParam
  AND REG_DATE < CAST(GETDATE() AS DATE)   -- exclude today
GROUP BY
    YEAR(REG_DATE),
    MONTH(REG_DATE),
    LEFT(JPJ_MODEL_DESCRIPTION, CHARINDEX(' - ', JPJ_MODEL_DESCRIPTION) - 1)
ORDER BY TOTAL DESC;
`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2);

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/registration/month/model/list_actual  Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});


// TO UPPER ALL MODEL - 17/11/2026
/* router.get('/api/registration/month/model/list_target', authenticate, async (req, res) => {
    try {
        const { month, year } = req.query;

        const parsedMonth = parseInt(month, 10) || '05';
        const parsedYear = parseInt(year, 10) || '2025';

        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().input('monthParam', parseInt(parsedMonth))
            .input('yearParam', parseInt(parsedYear)).query(`
SELECT
    CASE
        WHEN UPPER(MODEL) IN ('AXIA', 'AXIA E') THEN 'AXIA'
        ELSE MODEL
    END AS MODEL,
    CAST(SUM(target) AS INT) AS TARGET
FROM [DM_BRONZE].[CRKPI].[FlatFile_Target]
WHERE YEAR = @yearParam
  AND MONTH = @monthParam
  AND PARAMETER = 'New Car Reg'
GROUP BY
    CASE
        WHEN UPPER(MODEL) IN ('AXIA', 'AXIA E') THEN 'AXIA'
        ELSE MODEL
    END;
`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2);

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/registration/month/model/list_actual  Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

}); */


/**
 * @openapi
 * /api/registration/month/model/list_target:
 *   get:
 *     tags:
 *       - Registration
 *     summary: Monthly registration target by model
 *     description: Retrieves monthly new car registration target totals grouped by uppercased model name (merging AXIA E into AXIA) from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *     responses:
 *       200:
 *         description: Successfully retrieved monthly registration targets by model.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/registration/month/model/list_target', authenticate, async (req, res) => {
    try {
        const { month, year } = req.query;

        const parsedMonth = parseInt(month, 10) || '05';
        const parsedYear = parseInt(year, 10) || '2025';

        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().input('monthParam', parseInt(parsedMonth))
            .input('yearParam', parseInt(parsedYear)).query(`
SELECT
    CASE
        WHEN UPPER(LTRIM(RTRIM(MODEL))) IN ('AXIA', 'AXIA E') THEN 'AXIA'
        ELSE UPPER(LTRIM(RTRIM(MODEL)))
    END AS MODEL,
    CAST(SUM(target) AS INT) AS TARGET
FROM [DM_BRONZE].[CRKPI].[FlatFile_Target]
WHERE YEAR = @yearParam
  AND MONTH = @monthParam
  AND PARAMETER = 'New Car Reg'
GROUP BY
    CASE
        WHEN UPPER(LTRIM(RTRIM(MODEL))) IN ('AXIA', 'AXIA E') THEN 'AXIA'
        ELSE UPPER(LTRIM(RTRIM(MODEL)))
    END;
`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2);

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/registration/month/model/list_actual  Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});


/**
 * @openapi
 * /api/registration/month/region/list_actual:
 *   get:
 *     tags:
 *       - Registration
 *     summary: Monthly actual registrations by region
 *     description: Retrieves monthly actual registration counts grouped by active region (excluding today) from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *     responses:
 *       200:
 *         description: Successfully retrieved monthly actual registrations by region.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/registration/month/region/list_actual', authenticate, async (req, res) => {
    try {
        const { month, year } = req.query;

        const parsedMonth = parseInt(month, 10) || '05';
        const parsedYear = parseInt(year, 10) || '2025';

        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().input('monthParam', parseInt(parsedMonth))
            .input('yearParam', parseInt(parsedYear)).query(`
SELECT 
    OTL2.Region_2 AS [REGION],
    CASE
        WHEN OTL2.Region = 'East Coast (Zone 1)' THEN 'East Coast 1'
        WHEN OTL2.Region = 'East Coast (Zone 2)' THEN 'East Coast 2'
        ELSE OTL2.Region
    END AS [REGION_NAME],
    COUNT(*) AS ACTUAL_REG_COUNT
FROM DM_BRONZE.CRKPI.CRMDB_New_Car_Reg AC2
JOIN DM_GOLD.crkpi.OUTLET_TYPE OTL2 
    ON AC2.SALES_CENTER_CODE = OTL2.SLS_CODE 
WHERE MONTH(AC2.REG_DATE) = @monthParam
  AND YEAR(AC2.REG_DATE) = @yearParam
  AND OTL2.OUTLET_ACTIVE = 'Active'
  AND AC2.REG_DATE < CAST(GETDATE() AS DATE)   -- exclude today
GROUP BY OTL2.Region_2, OTL2.Region;
`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2);

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/registration/month/region/list_actual  Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});

/**
 * @openapi
 * /api/registration/month/region/list_actual_x:
 *   get:
 *     tags:
 *       - Registration
 *     summary: Monthly actual registrations by region (unfiltered)
 *     description: Retrieves monthly actual registration counts grouped by region without active-outlet or today exclusion filters from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *     responses:
 *       200:
 *         description: Successfully retrieved monthly actual registrations by region.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/registration/month/region/list_actual_x', authenticate, async (req, res) => {
    try {
        const { month, year } = req.query;

        const parsedMonth = parseInt(month, 10) || '05';
        const parsedYear = parseInt(year, 10) || '2025';

        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().input('monthParam', parseInt(parsedMonth))
            .input('yearParam', parseInt(parsedYear)).query(`
    SELECT 
        OTL2.Region_2 AS [REGION],
        CASE
            WHEN OTL2.Region = 'East Coast (Zone 1)' THEN 'East Coast 1'
            WHEN OTL2.Region = 'East Coast (Zone 2)' THEN 'East Coast 2'
            ELSE OTL2.Region
        END AS [REGION_NAME],
        COUNT(*) AS ACTUAL_REG_COUNT
    FROM DM_BRONZE.CRKPI.CRMDB_New_Car_Reg AC2
    JOIN DM_GOLD.crkpi.OUTLET_TYPE OTL2 
        ON AC2.SALES_CENTER_CODE = OTL2.SLS_CODE 
    WHERE MONTH(AC2.REG_DATE) = @monthParam
      AND YEAR(AC2.REG_DATE) = @yearParam
    GROUP BY OTL2.Region_2, OTL2.Region;
`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2);

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/registration/month/region/list_actual  Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});

/**
 * @openapi
 * /api/registration/month/region/list_target:
 *   get:
 *     tags:
 *       - Registration
 *     summary: Monthly registration target by region
 *     description: Retrieves monthly new car registration target totals grouped by region from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *     responses:
 *       200:
 *         description: Successfully retrieved monthly registration targets by region.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/registration/month/region/list_target', authenticate, async (req, res) => {
    try {
        const { month, year } = req.query;

        const parsedMonth = parseInt(month, 10) || '05';
        const parsedYear = parseInt(year, 10) || '2025';

        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().input('monthParam', parseInt(parsedMonth))
            .input('yearParam', parseInt(parsedYear)).query(`
    SELECT REGION, CAST(SUM(TARGET) AS INT) AS TARGET
    FROM [DM_BRONZE].[CRKPI].[FlatFile_Target]
    WHERE YEAR = @yearParam
    AND MONTH = @monthParam
    AND PARAMETER = 'New Car Reg'
    GROUP BY REGION
`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2);

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/registration/month/region/list_target  Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});



/**
 * @openapi
 * /api/registration/month/outlet/model/variant:
 *   get:
 *     tags:
 *       - Registration
 *     summary: Monthly registrations by model variant for an outlet
 *     description: Retrieves monthly actual registration counts grouped by JPJ model variant for a specific outlet and model (excluding today) from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *       - in: query
 *         name: outletcode
 *         required: false
 *         schema:
 *           type: integer
 *           default: 522105
 *         description: Sales center / outlet code.
 *       - in: query
 *         name: model
 *         required: false
 *         schema:
 *           type: string
 *           default: ''
 *         description: Model name substring filter (case-insensitive).
 *     responses:
 *       200:
 *         description: Successfully retrieved model variant counts for the outlet.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/registration/month/outlet/model/variant', authenticate, async (req, res) => {
    try {
        const { month, year, outletcode, model } = req.query;

        const parsedMonth = parseInt(month, 10) || '05';
        const parsedYear = parseInt(year, 10) || '2025';
        const parsedOutletCode = outletcode || '522105';
        const parsedModel = model || '';

        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().input('monthParam', parseInt(parsedMonth))
            .input('yearParam', parseInt(parsedYear)).input('outletCodeParam', parseInt(parsedOutletCode)).input('modelParam', parsedModel).query(`
    SELECT JPJ_MODEL_DESCRIPTION as [MODEL_VARIANT], COUNT(*) as [TOTAL]
    FROM [DM_BRONZE].[CRKPI].[CRMDB_New_Car_Reg]
    WHERE MONTH(REG_DATE) = @monthParam
    AND YEAR(REG_DATE) = @yearParam
    AND JPJ_MODEL_DESCRIPTION LIKE '%' + upper(@modelParam) + '%'
    AND SALES_CENTER_CODE = @outletCodeParam
    AND REG_DATE < CAST(GETDATE() AS DATE)   -- exclude today
    GROUP BY
    JPJ_MODEL_DESCRIPTION
    ORDER BY [TOTAL] DESC;
`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2);

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/registration/month/outlet/model/variant  Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});


/**
 * @openapi
 * /api/registration/month/model/variant:
 *   get:
 *     tags:
 *       - Registration
 *     summary: Monthly registrations by model variant
 *     description: Retrieves monthly actual registration counts grouped by JPJ model variant matching a model name (excluding today) from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *       - in: query
 *         name: model
 *         required: false
 *         schema:
 *           type: string
 *           default: ZZZ
 *         description: Model name substring filter (case-insensitive).
 *     responses:
 *       200:
 *         description: Successfully retrieved model variant counts.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/registration/month/model/variant', authenticate, async (req, res) => {
    try {
        const { month, year, model } = req.query;

        const parsedMonth = parseInt(month, 10) || '05';
        const parsedYear = parseInt(year, 10) || '2025';
        const parsedModel = model || 'ZZZ';

        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().input('monthParam', parseInt(parsedMonth))
            .input('yearParam', parseInt(parsedYear)).input('modelParam', parsedModel).query(`
    SELECT JPJ_MODEL_DESCRIPTION as [MODEL_VARIANT], COUNT(*) as [TOTAL]
    FROM [DM_BRONZE].[CRKPI].[CRMDB_New_Car_Reg]
    WHERE MONTH(REG_DATE) = @monthParam
    AND YEAR(REG_DATE) = @yearParam
    AND JPJ_MODEL_DESCRIPTION LIKE '%' + upper(@modelParam) + '%'
    AND REG_DATE < CAST(GETDATE() AS DATE)   -- exclude today
    GROUP BY
    JPJ_MODEL_DESCRIPTION
    ORDER BY [TOTAL] DESC;
`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2);

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/registration/month/model/variant  Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});


/**
 * @openapi
 * /api/booking/month/model/list_actual:
 *   get:
 *     tags:
 *       - Booking
 *     summary: Monthly actual bookings by FMR ID
 *     description: Retrieves combined monthly branch and dealer actual booking counts grouped by FMR_ID from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *       - in: query
 *         name: model
 *         required: false
 *         schema:
 *           type: string
 *         description: Optional model parameter.
 *       - in: query
 *         name: fmrid
 *         required: false
 *         schema:
 *           type: string
 *         description: Optional comma-separated list of FMR IDs.
 *     responses:
 *       200:
 *         description: Successfully retrieved monthly actual bookings by FMR ID.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/booking/month/model/list_actual', authenticate, async (req, res) => {
    try {
        const { month, year, model, fmrid } = req.query;

        const parsedMonth = parseInt(month, 10) || 5;
        const parsedYear = parseInt(year, 10) || 2025;
        const parsedModel = model || 'ZZZ';
        const parsedFmrid = fmrid
            ? fmrid.split(',')
            : ['XXX'];

        const startTime = performance.now();
        const pool = await getMssqlPool();

        const request = pool.request()
            .input('monthParam', parsedMonth)
            .input('yearParam', parsedYear);

        const placeholders = parsedFmrid.map((id, index) => {
            request.input(`fmrid${index}`, id);
            return `@fmrid${index}`;
        }).join(',');

        const result = await request.query(`
SELECT 
    FMR_ID, 
    COUNT(*) AS [TOTAL]
FROM [DM_SILVER].[CRKPI].[Booking]
WHERE MONTH(BOOKING_DATE) = @monthParam
  AND YEAR(BOOKING_DATE) = @yearParam
GROUP BY FMR_ID
ORDER BY [TOTAL] DESC;
`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2);

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/booking/month/model/list_actual  Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});


/**
 * @openapi
 * /api/booking/month/model/list_target:
 *   get:
 *     tags:
 *       - Booking
 *     summary: Monthly booking target by model
 *     description: Retrieves monthly booking target totals grouped by model (merging AXIA E into AXIA) from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *       - in: query
 *         name: model
 *         required: false
 *         schema:
 *           type: string
 *         description: Optional model parameter.
 *       - in: query
 *         name: fmrid
 *         required: false
 *         schema:
 *           type: string
 *         description: Optional comma-separated list of FMR IDs.
 *     responses:
 *       200:
 *         description: Successfully retrieved monthly booking targets by model.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/booking/month/model/list_target', authenticate, async (req, res) => {
    try {
        const { month, year, model, fmrid } = req.query;

        const parsedMonth = parseInt(month, 10) || '05';
        const parsedYear = parseInt(year, 10) || '2025';
        const parsedModel = model || 'ZZZ';
        const parsedFmrid = fmrid
            ? fmrid.split(',')
            : ['XXX'];

        const startTime = performance.now();
        const pool = await getMssqlPool();

        const request = pool.request()
            .input('monthParam', parsedMonth)
            .input('yearParam', parsedYear);

        const placeholders = parsedFmrid.map((id, index) => {
            request.input(`fmrid${index}`, id);
            return `@fmrid${index}`;
        }).join(',');

        const result = await request.query(`
SELECT CASE WHEN MODEL = 'AXIA E' THEN 'AXIA' ELSE MODEL END AS MODEL, 
	   FLOOR(SUM(TARGET)) as TOTAL
  FROM [DM_BRONZE].[CRKPI].[FlatFile_Target]
  WHERE Parameter = 'Booking'
  AND Year = @yearParam
  AND Month = @monthParam
  GROUP BY CASE WHEN MODEL = 'AXIA E' THEN 'AXIA' ELSE MODEL END
  ORDER BY TOTAL DESC
`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2);

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/booking/month/model/all  Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});



/**
 * @openapi
 * /api/booking/month/outlet/model:
 *   get:
 *     tags:
 *       - Booking
 *     summary: Monthly branch bookings by outlet and FMR IDs
 *     description: Retrieves monthly branch booking counts grouped by FMR_ID for a specific outlet code and comma-separated FMR IDs from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *       - in: query
 *         name: outletcode
 *         required: false
 *         schema:
 *           type: string
 *           default: ZZZ
 *         description: Sales center / outlet code.
 *       - in: query
 *         name: model
 *         required: false
 *         schema:
 *           type: string
 *         description: Optional model parameter.
 *       - in: query
 *         name: fmrid
 *         required: false
 *         schema:
 *           type: string
 *           default: XXX
 *         description: Comma-separated list of FMR IDs to filter by.
 *     responses:
 *       200:
 *         description: Successfully retrieved outlet booking counts by FMR ID.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/booking/month/outlet/model', authenticate, async (req, res) => {
    try {
        const { month, year, outletcode, model, fmrid } = req.query;

        const parsedMonth = parseInt(month, 10) || 5;
        const parsedYear = parseInt(year, 10) || 2025;
        const parsedModel = model || 'ZZZ';
        const parsedOutletCode = outletcode || 'ZZZ';
        const parsedFmrid = fmrid
            ? fmrid.split(',')
            : ['XXX'];

        const startTime = performance.now();
        const pool = await getMssqlPool();

        const request = pool.request()
            .input('monthParam', parsedMonth)
            .input('yearParam', parsedYear)
            .input('outletCodeParam', parsedOutletCode);

        const placeholders = parsedFmrid.map((id, index) => {
            request.input(`fmrid${index}`, id);
            return `@fmrid${index}`;
        }).join(',');

        const result = await request.query(`
            SELECT FMR_ID, COUNT(*) AS [TOTAL]
            FROM [DM_SILVER].[CRKPI].[Booking]
            WHERE MONTH(BOOKING_DATE) = @monthParam
            AND YEAR(BOOKING_DATE) = @yearParam
            AND SALES_CENTER_CODE = @outletCodeParam
            AND FMR_ID IN (${placeholders})
            GROUP BY FMR_ID
            ORDER BY [TOTAL] DESC
`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2);

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/booking/month/outlet/model  Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});


/**
 * @openapi
 * /api/maintenance/model/all:
 *   get:
 *     tags:
 *       - Maintenance
 *     summary: List all active vehicle models
 *     description: Retrieves all active vehicle family model, color, and FMR ID mappings from the Oracle database.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: fmrid
 *         required: false
 *         schema:
 *           type: string
 *         description: Optional comma-separated FMR IDs parameter.
 *     responses:
 *       200:
 *         description: Successfully retrieved vehicle model master data.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Oracle database query error.
 */
router.get('/api/maintenance/model/all', authenticate, async (req, res) => {
    try {

        const { fmrid } = req.query;
        const parsedFmrid = fmrid
            ? fmrid.split(',')
            : ['XXX'];

        // Create :1,:2,:3,:4
        const placeholders = parsedFmrid
            .map((_, index) => `:${index + 1}`)
            .join(',');


        const startTime = performance.now();
        const pool = await getOraclePool();   // pool object
        const conn = await pool.getConnection();

        const sql = `
    select distinct
        a.id as fmr_id,
        a.vml_manufacturing_code as model_code,
        b.vcl_code,
        b.description as vcl_description,
        c.jpj_model_description,
        d.description,
        TRIM(REGEXP_REPLACE(d.description, 'PERODUA|\\(NEW\\)', '', 1, 0, 'i')) AS model
    from dna.sndsd_family_model_colors a,
         dna.sndsd_vehicle_colors b,
         dna.sndsd_family_models c,
         dna.sndsd_vehicle_family_groups d,
         dna.sndsd_vehicle_families e
    where a.record_status = 'E'
      and a.vcl_code = b.vcl_code
      and a.fml_id = c.id
      and e.vfp_id = d.id
      and c.vfy_id = e.id
`;

        const result = await conn.execute(
            sql,
            // parsedFmrid,
            [],
            { outFormat: oracledb.OUT_FORMAT_OBJECT }
        );

        await conn.close();
        const duration = (performance.now() - startTime).toFixed(2);
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/maintenance/model/all  Params: " + JSON.stringify(req.query));

        //res.json(result.rows);
        res.status(200).json({
            success: true,
            count: result.rows.length,
            data: result.rows
        });
    } catch (err) {
        console.error('Oracle error:', err);
        res.status(500).json({ error: err + '. Oracle query failed' });
    }
});


/**
 * @openapi
 * /api/maintenance/model/fmr_id:
 *   get:
 *     tags:
 *       - Maintenance
 *     summary: Get vehicle models by FMR IDs
 *     description: Retrieves active vehicle model, color, and JPJ description details filtered by one or more comma-separated FMR IDs from Oracle.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: fmrid
 *         required: false
 *         schema:
 *           type: string
 *           default: XXX
 *         description: Comma-separated list of FMR IDs.
 *     responses:
 *       200:
 *         description: Successfully retrieved matching vehicle model records.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Oracle database query error.
 */
router.get('/api/maintenance/model/fmr_id', authenticate, async (req, res) => {
    try {

        const { fmrid } = req.query;
        const parsedFmrid = fmrid
            ? fmrid.split(',')
            : ['XXX'];

        // Create :1,:2,:3,:4
        const placeholders = parsedFmrid
            .map((_, index) => `:${index + 1}`)
            .join(',');


        const startTime = performance.now();
        const pool = await getOraclePool();   // pool object
        const conn = await pool.getConnection();

        const sql = `
    select distinct
        a.id as fmr_id,
        a.vml_manufacturing_code as model_code,
        b.vcl_code,
        b.description as vcl_description,
        c.jpj_model_description,
        d.description,
        TRIM(REGEXP_REPLACE(d.description, 'PERODUA|\\(NEW\\)', '', 1, 0, 'i')) AS model
    from dna.sndsd_family_model_colors a,
         dna.sndsd_vehicle_colors b,
         dna.sndsd_family_models c,
         dna.sndsd_vehicle_family_groups d,
         dna.sndsd_vehicle_families e
    where a.record_status = 'E'
      and a.vcl_code = b.vcl_code
      and a.fml_id = c.id
      and e.vfp_id = d.id
      and c.vfy_id = e.id
      and a.id IN (${placeholders})
`;

        const result = await conn.execute(
            sql,
            parsedFmrid,
            { outFormat: oracledb.OUT_FORMAT_OBJECT }
        );

        await conn.close();
        const duration = (performance.now() - startTime).toFixed(2);
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/maintenance/model/fmr_id  Params: " + JSON.stringify(req.query));

        //res.json(result.rows);
        res.status(200).json({
            success: true,
            count: result.rows.length,
            data: result.rows
        });
    } catch (err) {
        console.error('Oracle error:', err);
        res.status(500).json({ error: err + '. Oracle query failed' });
    }
});


/**
 * @openapi
 * /api/maintenance/model/model:
 *   get:
 *     tags:
 *       - Maintenance
 *     summary: Search vehicle models by model name
 *     description: Retrieves active vehicle model, color, and FMR ID details matching a model description substring from Oracle.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: model
 *         required: true
 *         schema:
 *           type: string
 *         description: Model name substring to search (case-insensitive).
 *         example: MYVI
 *     responses:
 *       200:
 *         description: Successfully retrieved matching vehicle models.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Oracle database query error.
 */
router.get('/api/maintenance/model/model', authenticate, async (req, res) => {
    try {

        const { model } = req.query;
        const parsedModel = model;



        const startTime = performance.now();
        const pool = await getOraclePool();   // pool object
        const conn = await pool.getConnection();

        const result = await conn.execute(`
    select distinct
        a.id as fmr_id,
        a.vml_manufacturing_code as model_code,
        b.vcl_code,
        b.description as vcl_description,
        c.jpj_model_description,
        d.description,
        TRIM(REGEXP_REPLACE(d.description, 'PERODUA|\\(NEW\\)', '', 1, 0, 'i')) AS model
    from dna.sndsd_family_model_colors a,
         dna.sndsd_vehicle_colors b,
         dna.sndsd_family_models c,
         dna.sndsd_vehicle_family_groups d,
         dna.sndsd_vehicle_families e
    where a.record_status = 'E'
      and a.vcl_code = b.vcl_code
      and a.fml_id = c.id
      and e.vfp_id = d.id
      and c.vfy_id = e.id
      and UPPER(d.description) LIKE '%' || UPPER(:model) || '%'
`,
            { model: parsedModel },
            { outFormat: oracledb.OUT_FORMAT_OBJECT }
        );

        await conn.close();
        const duration = (performance.now() - startTime).toFixed(2);
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/dashboard/ack_registration  Params: " + JSON.stringify(req.query));

        //res.json(result.rows);
        res.status(200).json({
            success: true,
            count: result.rows.length,
            data: result.rows
        });
    } catch (err) {
        console.error('Oracle error:', err);
        res.status(500).json({ error: err + '. Oracle query failed' });
    }
});


/**
 * @openapi
 * /api/registration/mnt_listRegionOutlet:
 *   get:
 *     tags:
 *       - Registration
 *     summary: Monthly registration actual vs target by outlet in a region
 *     description: Retrieves monthly actual and target new car registrations with achievement percentages for active outlets within a specified region from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *       - in: query
 *         name: region
 *         required: false
 *         schema:
 *           type: string
 *           default: C1
 *         description: Region code (e.g. C1, C2, EC1, EC2, EM, N, S, FMD).
 *     responses:
 *       200:
 *         description: Successfully retrieved outlet registration performance for the region.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
// List actual monthly registration by month (Outlets)
router.get('/api/registration/mnt_listRegionOutlet', authenticate, async (req, res) => {
    try {
        const { month, year, region } = req.query;

        const parsedMonth = parseInt(month, 10) || '05';
        const parsedYear = parseInt(year, 10) || '2025';
        const parsedRegion = region || 'C1';

        // console.log(parsedRegion);

        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().input('monthParam', parseInt(parsedMonth))
            .input('yearParam', parseInt(parsedYear)).input('regionParam', parsedRegion).query(`
WITH TargetData AS (
    SELECT 
        OTL2.Region_2 AS [REGION],
        TR2.[Outlet Code] AS OUTLET_CODE,
        SUM(TRY_CAST(TR2.Target AS INT)) AS TARGET_REG_COUNT
    FROM DM_BRONZE.crkpi.FlatFile_Target TR2 
    JOIN DM_GOLD.crkpi.OUTLET_TYPE OTL2 
        ON TR2.[Outlet Code] = OTL2.SLS_CODE 
    WHERE TR2.Parameter = 'New Car Reg' 
      AND TR2.Month = @monthParam 
      AND TR2.Year = @yearParam
      AND OTL2.OUTLET_ACTIVE = 'Active'
      AND OTL2.REGION_2 = @regionParam
    GROUP BY OTL2.Region_2, TR2.[Outlet Code]
),
ActualData AS (
    SELECT 
        OTL2.Region_2 AS [REGION], 
        AC2.SALES_CENTER_CODE AS OUTLET_CODE, 
        AC2.SALES_CENTER_NAME AS OUTLET_NAME, 
        COUNT(*) AS REG_COUNT
    FROM DM_BRONZE.CRKPI.CRMDB_New_Car_Reg AC2
    JOIN DM_GOLD.crkpi.OUTLET_TYPE OTL2 
        ON AC2.SALES_CENTER_CODE = OTL2.SLS_CODE 
    WHERE MONTH(AC2.REG_DATE) = @monthParam
      AND YEAR(AC2.REG_DATE) = @yearParam
      AND OTL2.OUTLET_ACTIVE = 'Active'
      AND OTL2.REGION_2 = @regionParam
    GROUP BY OTL2.Region_2, AC2.SALES_CENTER_CODE, AC2.SALES_CENTER_NAME
)
SELECT 
    ISNULL(a.[REGION], t.[REGION]) AS [REGION],
    ISNULL(a.OUTLET_CODE, t.OUTLET_CODE) AS OUTLET_CODE,
    ISNULL(a.OUTLET_NAME, 'No Name Registered') AS OUTLET_NAME,
    ISNULL(t.TARGET_REG_COUNT, 0) AS TARGET_REG_COUNT,
    ISNULL(a.REG_COUNT, 0) AS ACTUAL_REG_COUNT,
    
    -- 1. No Decimal Places (rounded to nearest integer)
    CASE 
        WHEN ISNULL(t.TARGET_REG_COUNT, 0) = 0 THEN 0
        ELSE CAST(ROUND((ISNULL(a.REG_COUNT, 0) * 100.0) / t.TARGET_REG_COUNT, 0) AS INT)
    END AS REG_PCTG,

    -- 2. One Decimal Place
    CASE 
        WHEN ISNULL(t.TARGET_REG_COUNT, 0) = 0 THEN 0.0
        ELSE CAST((ISNULL(a.REG_COUNT, 0) * 100.0) / t.TARGET_REG_COUNT AS DECIMAL(10,1))
    END AS REG_PCTG_1,

    -- 3. Two Decimal Places
    CASE 
        WHEN ISNULL(t.TARGET_REG_COUNT, 0) = 0 THEN 0.00
        ELSE CAST((ISNULL(a.REG_COUNT, 0) * 100.0) / t.TARGET_REG_COUNT AS DECIMAL(10,2))
    END AS REG_PCTG_2

FROM TargetData t
FULL OUTER JOIN ActualData a 
    ON t.OUTLET_CODE = a.OUTLET_CODE
ORDER BY REG_PCTG_2 DESC;
`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2);

        // To change 'Veh Br - ' to 'PSSB' 
        const updatedRecords = result.recordset.map(item => {
            if (item.OUTLET_NAME && item.OUTLET_NAME.startsWith('Veh Br-')) {
                return {
                    ...item,
                    OUTLET_NAME: item.OUTLET_NAME.replace('Veh Br-', 'PSSB ')
                };
            }
            return item;
        });

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/registration/mnt_listRegionOutlet Params: " + JSON.stringify(req.query));




        // Ori
        /* res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        }); */


        // Modified JSON
        res.status(200).json({
            success: true,
            count: updatedRecords.length,
            data: updatedRecords
        });

    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});



/**
 * @openapi
 * /api/registration/mnt_listModelOutlet:
 *   get:
 *     tags:
 *       - Registration
 *     summary: Monthly registration actual vs target by model for an outlet
 *     description: Retrieves monthly actual and target new car registrations grouped by model (merging AXIA E into AXIA) with percentages for a specific outlet from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *       - in: query
 *         name: region
 *         required: false
 *         schema:
 *           type: string
 *           default: C1
 *         description: Region code.
 *       - in: query
 *         name: outletcode
 *         required: false
 *         schema:
 *           type: string
 *           default: '522105'
 *         description: Sales center / outlet code.
 *     responses:
 *       200:
 *         description: Successfully retrieved model registration performance for the outlet.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
// List actual monthly registration by month (Outlets)
router.get('/api/registration/mnt_listModelOutlet', authenticate, async (req, res) => {
    try {
        const { month, year, region, outletcode } = req.query;

        const parsedMonth = parseInt(month, 10) || '05';
        const parsedYear = parseInt(year, 10) || '2025';
        const parsedRegion = region || 'C1';
        const parsedOutletCode = outletcode || '522105';

        // console.log(parsedRegion);

        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().input('monthParam', parseInt(parsedMonth))
            .input('yearParam', parseInt(parsedYear)).input('regionParam', parsedRegion).input('outletCodeParam', parsedOutletCode).query(`
WITH TargetData AS (
    SELECT 
        OTL2.Region_2 AS [REGION],
        TR2.[Outlet Code] AS OUTLET_CODE,
        -- Merge AXIA E into AXIA
        CASE 
            WHEN LTRIM(RTRIM(TR2.Model)) = 'AXIA E' THEN 'AXIA'
            ELSE LTRIM(RTRIM(TR2.Model))
        END AS [MODEL],
        SUM(TRY_CAST(TR2.Target AS INT)) AS TARGET_REG_COUNT
    FROM DM_BRONZE.crkpi.FlatFile_Target TR2 
    JOIN DM_GOLD.crkpi.OUTLET_TYPE OTL2 
        ON TR2.[Outlet Code] = OTL2.SLS_CODE 
    WHERE TR2.Parameter = 'New Car Reg' 
      AND TR2.Month = @monthParam 
      AND TR2.Year = @yearParam
      AND OTL2.OUTLET_ACTIVE = 'Active'
      AND TR2.[Outlet Code] = @outletCodeParam
    GROUP BY 
        OTL2.Region_2, 
        TR2.[Outlet Code], 
        CASE 
            WHEN LTRIM(RTRIM(TR2.Model)) = 'AXIA E' THEN 'AXIA'
            ELSE LTRIM(RTRIM(TR2.Model))
        END
),
ActualData AS (
    SELECT 
        t.[REGION],
        t.OUTLET_CODE,
        t.[MODEL],
        ISNULL((
            SELECT TOP 1 AC2.SALES_CENTER_NAME
            FROM DM_BRONZE.CRKPI.CRMDB_New_Car_Reg AC2
            WHERE MONTH(AC2.REG_DATE) = @monthParam 
              AND YEAR(AC2.REG_DATE) = @yearParam
              AND AC2.SALES_CENTER_CODE = t.OUTLET_CODE
              AND AC2.SALES_CENTER_NAME IS NOT NULL
        ), 'No Name Registered') AS OUTLET_NAME,
        (
            SELECT COUNT(*) 
            FROM DM_BRONZE.CRKPI.CRMDB_New_Car_Reg AC2
            WHERE MONTH(AC2.REG_DATE) = @monthParam 
              AND YEAR(AC2.REG_DATE) = @yearParam
              AND AC2.SALES_CENTER_CODE = t.OUTLET_CODE
              AND AC2.JPJ_MODEL_DESCRIPTION LIKE '%' + t.[MODEL] + '%'
        ) AS REG_COUNT
    FROM TargetData t
)
SELECT 
    ISNULL(a.[REGION], t.[REGION]) AS [REGION],
    ISNULL(a.OUTLET_CODE, t.OUTLET_CODE) AS OUTLET_CODE,
    ISNULL(a.OUTLET_NAME, 'No Name Registered') AS OUTLET_NAME,
    ISNULL(t.[MODEL], a.[MODEL]) AS [MODEL],
    ISNULL(t.TARGET_REG_COUNT, 0) AS TARGET_REG_COUNT,
    ISNULL(a.REG_COUNT, 0) AS ACTUAL_REG_COUNT,

    -- No decimal places
    CASE 
        WHEN ISNULL(t.TARGET_REG_COUNT, 0) = 0 THEN 0
        ELSE CAST(ROUND((ISNULL(a.REG_COUNT, 0) * 100.0) / t.TARGET_REG_COUNT, 0) AS INT)
    END AS REG_PCTG,

    -- One decimal place
    CASE 
        WHEN ISNULL(t.TARGET_REG_COUNT, 0) = 0 THEN 0.0
        ELSE CAST((ISNULL(a.REG_COUNT, 0) * 100.0) / t.TARGET_REG_COUNT AS DECIMAL(10,1))
    END AS REG_PCTG_1,

    -- Two decimal places
    CASE 
        WHEN ISNULL(t.TARGET_REG_COUNT, 0) = 0 THEN 0.00
        ELSE CAST((ISNULL(a.REG_COUNT, 0) * 100.0) / t.TARGET_REG_COUNT AS DECIMAL(10,2))
    END AS REG_PCTG_2

FROM TargetData t
FULL OUTER JOIN ActualData a 
    ON t.OUTLET_CODE = a.OUTLET_CODE AND t.[MODEL] = a.[MODEL]
ORDER BY REG_PCTG_2 DESC;
`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2);

        // To change 'Veh Br - ' to 'PSSB' 
        const updatedRecords = result.recordset.map(item => {
            if (item.OUTLET_NAME && item.OUTLET_NAME.startsWith('Veh Br-')) {
                return {
                    ...item,
                    OUTLET_NAME: item.OUTLET_NAME.replace('Veh Br-', 'PSSB ')
                };
            }
            return item;
        });

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/registration/mnt_listModelOutlet Params: " + JSON.stringify(req.query));




        // Ori
        /* res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        }); */


        // Modified JSON
        res.status(200).json({
            success: true,
            count: updatedRecords.length,
            data: updatedRecords
        });

    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});



/**
 * @openapi
 * /api/registration/mnt_outletModelResult:
 *   get:
 *     tags:
 *       - Registration
 *     summary: Monthly outlet model registration summary
 *     description: Retrieves summary metrics (total models, models below 50% achievement, average percentage, and lowest-performing model) for a specific outlet from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *       - in: query
 *         name: region
 *         required: false
 *         schema:
 *           type: string
 *           default: C1
 *         description: Region code.
 *       - in: query
 *         name: outletcode
 *         required: false
 *         schema:
 *           type: string
 *           default: '522105'
 *         description: Sales center / outlet code.
 *     responses:
 *       200:
 *         description: Successfully retrieved outlet model summary metrics.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
// List actual model monthly registration by month bu outlet
router.get('/api/registration/mnt_outletModelResult', authenticate, async (req, res) => {
    try {

        const { month, year, region, outletcode } = req.query;

        const parsedMonth = parseInt(month, 10) || '05';
        const parsedYear = parseInt(year, 10) || '2025';
        const parsedRegion = region || 'C1';
        const parsedOutletCode = outletcode || '522105';

        // console.log(parsedRegion);

        // To calculate query time taken
        const startTime = performance.now();

        const pool = await getMssqlPool();
        const result = await pool.request().input('monthParam', parseInt(parsedMonth))
            .input('yearParam', parseInt(parsedYear)).input('regionParam', parsedRegion).input('outletCodeParam', parsedOutletCode).query(`
WITH TargetData AS (
    SELECT 
        OTL2.Region_2 AS [REGION],
        TR2.[Outlet Code] AS OUTLET_CODE,
        TR2.Model AS [MODEL],
        SUM(TRY_CAST(TR2.Target AS INT)) AS TARGET_REG_COUNT
    FROM DM_BRONZE.crkpi.FlatFile_Target TR2 
    JOIN DM_GOLD.crkpi.OUTLET_TYPE OTL2 
        ON TR2.[Outlet Code] = OTL2.SLS_CODE 
    WHERE TR2.Parameter = 'New Car Reg' 
      AND TR2.Month = @monthParam 
      AND TR2.Year = @yearParam
      AND OTL2.OUTLET_ACTIVE = 'Active'
      AND TR2.[Outlet Code] = @outletCodeParam
      --AND TR2.Model <> 'AXIA E'
    GROUP BY OTL2.Region_2, TR2.[Outlet Code], TR2.Model
),
ActualData AS (
    SELECT 
        t.[REGION],
        t.OUTLET_CODE,
        t.[MODEL],
        t.TARGET_REG_COUNT,
        (
            SELECT COUNT(*) 
            FROM DM_BRONZE.CRKPI.CRMDB_New_Car_Reg AC2
            WHERE MONTH(AC2.REG_DATE) = @monthParam 
              AND YEAR(AC2.REG_DATE) = @yearParam
              AND AC2.SALES_CENTER_CODE = t.OUTLET_CODE
              AND AC2.JPJ_MODEL_DESCRIPTION LIKE '%' + t.[MODEL] + '%'
              --AND AC2.JPJ_MODEL_DESCRIPTION <> 'AXIA - 1000 E (MANUAL)'
        ) AS REG_COUNT
    FROM TargetData t
),
CalculatedData AS (
    SELECT 
        OUTLET_CODE,
        [MODEL],
        TARGET_REG_COUNT,
        REG_COUNT,
        CASE 
            WHEN TARGET_REG_COUNT = 0 THEN 0.0
            ELSE (REG_COUNT * 100.0) / TARGET_REG_COUNT
        END AS REG_PCTG
    FROM ActualData
),
SummaryData AS (
    SELECT 
        OUTLET_CODE, -- Hardcoded to match your WHERE filter cleanly
        COUNT(*) AS TOTAL_ROWS,
        SUM(CASE WHEN REG_PCTG < 50 THEN 1 ELSE 0 END) AS ROWS_BELOW_50,
        
        -- 0 Decimal Places (Rounded)
        CAST(ROUND(AVG(REG_PCTG), 0) AS INT) AS AVERAGE_REG_PCTG,
        
        -- 1 Decimal Place
        CAST(AVG(REG_PCTG) AS DECIMAL(10,1)) AS AVERAGE_REG_PCTG_1,
        
        -- 2 Decimal Places
        CAST(AVG(REG_PCTG) AS DECIMAL(10,2)) AS AVERAGE_REG_PCTG_2,
        
        (SELECT TOP 1 [MODEL] FROM CalculatedData ORDER BY REG_PCTG ASC, [MODEL] ASC) AS LOWEST_MODEL
        
    FROM CalculatedData
    GROUP BY OUTLET_CODE
)
-- Fetch the name exactly once at the end to keep query cost low
SELECT 
    s.OUTLET_CODE,
    ISNULL((
        SELECT TOP 1 AC2.SALES_CENTER_NAME
        FROM DM_BRONZE.CRKPI.CRMDB_New_Car_Reg AC2
        WHERE MONTH(AC2.REG_DATE) = @monthParam  
          AND YEAR(AC2.REG_DATE) = @yearParam
          AND AC2.SALES_CENTER_CODE = s.OUTLET_CODE
          AND AC2.SALES_CENTER_NAME IS NOT NULL
    ), 'No Name Registered') AS OUTLET_NAME,
    s.TOTAL_ROWS,
    s.ROWS_BELOW_50,
    s.AVERAGE_REG_PCTG,
    s.AVERAGE_REG_PCTG_1,
    s.AVERAGE_REG_PCTG_2,
    s.LOWEST_MODEL
FROM SummaryData s;
`);
        //res.json(result.recordset);

        // Calculate the duration
        const duration = (performance.now() - startTime).toFixed(2)

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/registration/mnt_outletModelResult Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});


/**
 * @openapi
 * /api/registration/mnt_RegionOutletSummary:
 *   get:
 *     tags:
 *       - Registration
 *     summary: Monthly regional outlet registration summary
 *     description: Retrieves summary statistics (total outlets, count below threshold, average achievement percentage, and highest-performing outlet) for a region from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *       - in: query
 *         name: region
 *         required: false
 *         schema:
 *           type: string
 *           default: C1
 *         description: Region code (e.g. C1, C2, EC1, EC2, EM, N, S, FMD).
 *     responses:
 *       200:
 *         description: Successfully retrieved regional outlet summary.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
// List actual monthly registration by month (Outlets)
router.get('/api/registration/mnt_RegionOutletSummary', authenticate, async (req, res) => {
    try {
        const { month, year, region } = req.query;

        const parsedMonth = parseInt(month, 10) || '05';
        const parsedYear = parseInt(year, 10) || '2025';
        const parsedRegion = region || 'C1';

        // console.log(parsedRegion);

        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().input('monthParam', parseInt(parsedMonth))
            .input('yearParam', parseInt(parsedYear)).input('regionParam', parsedRegion).query(`
WITH TargetData AS (
    SELECT 
        OTL2.Region_2 AS [REGION],
        TR2.[Outlet Code] AS OUTLET_CODE,
        SUM(TRY_CAST(TR2.Target AS INT)) AS TARGET_REG_COUNT
    FROM DM_BRONZE.crkpi.FlatFile_Target TR2 
    JOIN DM_GOLD.crkpi.OUTLET_TYPE OTL2 
        ON TR2.[Outlet Code] = OTL2.SLS_CODE 
    WHERE TR2.Parameter = 'New Car Reg' 
      AND TR2.Month = @monthParam
      AND TR2.Year = @yearParam
      AND OTL2.OUTLET_ACTIVE = 'Active'
      AND OTL2.REGION_2 = @regionParam
    GROUP BY OTL2.Region_2, TR2.[Outlet Code]
),
ActualData AS (
    SELECT 
        OTL2.Region_2 AS [REGION], 
        AC2.SALES_CENTER_CODE AS OUTLET_CODE, 
        AC2.SALES_CENTER_NAME AS OUTLET_NAME, 
        COUNT(*) AS REG_COUNT
    FROM DM_BRONZE.CRKPI.CRMDB_New_Car_Reg AC2
    JOIN DM_GOLD.crkpi.OUTLET_TYPE OTL2 
        ON AC2.SALES_CENTER_CODE = OTL2.SLS_CODE 
    WHERE MONTH(AC2.REG_DATE) = @monthParam
      AND YEAR(AC2.REG_DATE) = @yearParam
      AND OTL2.OUTLET_ACTIVE = 'Active'
      AND OTL2.REGION_2 = @regionParam
    GROUP BY OTL2.Region_2, AC2.SALES_CENTER_CODE, AC2.SALES_CENTER_NAME
),
DetailedResults AS (
    SELECT 
        ISNULL(a.[REGION], t.[REGION]) AS [REGION],
        ISNULL(a.OUTLET_CODE, t.OUTLET_CODE) AS OUTLET_CODE,
        ISNULL(a.OUTLET_NAME, 'No Name Registered') AS OUTLET_NAME,
        ISNULL(t.TARGET_REG_COUNT, 0) AS TARGET_REG_COUNT,
        ISNULL(a.REG_COUNT, 0) AS ACTUAL_REG_COUNT,
        CASE 
            WHEN ISNULL(t.TARGET_REG_COUNT, 0) = 0 THEN 0.00
            ELSE CAST((ISNULL(a.REG_COUNT, 0) * 100.0) / t.TARGET_REG_COUNT AS DECIMAL(10,2))
        END AS REG_PCTG_2
    FROM TargetData t
    FULL OUTER JOIN ActualData a 
        ON t.OUTLET_CODE = a.OUTLET_CODE
),
RankedResults AS (
    SELECT 
        OUTLET_CODE,
        OUTLET_NAME,
        REG_PCTG_2,
        COUNT(*) OVER() AS TOTAL_ROWS,
        AVG(CAST(REG_PCTG_2 AS FLOAT)) OVER() AS AVERAGE_REG_PCTG,
        SUM(CASE WHEN REG_PCTG_2 < 80.00 THEN 1 ELSE 0 END) OVER() AS ROWS_BELOW_50,
        ROW_NUMBER() OVER(ORDER BY REG_PCTG_2 DESC, ACTUAL_REG_COUNT DESC) AS RowNum
    FROM DetailedResults
)
SELECT 
    TOTAL_ROWS,
    ROWS_BELOW_50,
    
    -- 1. No Decimal Places (Rounded to nearest integer)
    CAST(ROUND(AVERAGE_REG_PCTG, 0) AS INT) AS AVERAGE_REG_PCTG,
    
    -- 2. One Decimal Place
    CAST(AVERAGE_REG_PCTG AS DECIMAL(10,1)) AS AVERAGE_REG_PCTG_1,
    
    -- 3. Two Decimal Places
    CAST(AVERAGE_REG_PCTG AS DECIMAL(10,2)) AS AVERAGE_REG_PCTG_2,
    
    OUTLET_CODE AS HIGHEST_OUTLET_CODE,
    OUTLET_NAME AS HIGHEST_OUTLET_NAME,
    REG_PCTG_2 AS HIGHEST_REG_PCTG
FROM RankedResults
WHERE RowNum = 1;
`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2);

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/registration/mnt_RegionOutletSummary Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});


/**
 * @openapi
 * /api/dashboard/server_test:
 *   get:
 *     tags:
 *       - System
 *     summary: Dashboard server connectivity test
 *     description: Executes a sample 2025 new car registration count query against MS SQL Server to verify server and database availability.
 *     security:
 *       - bearerAuth: []
 *     responses:
 *       200:
 *         description: Successfully retrieved test query result.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/dashboard/server_test', authenticate, async (req, res) => {
    try {
        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().query(`SELECT COUNT(*) as 'total_reg_year'
    FROM [DM_BRONZE].[CRKPI].[CRMDB_New_Car_Reg]
    WHERE YEAR(REG_DATE) = '2025'`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2);

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/dashboard/year_regActual");
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] failed: /api/dashboard/year_regActual " + err.message);
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});



// Booking

/**
 * @openapi
 * /api/dashboard/mnt_bkgActual:
 *   get:
 *     tags:
 *       - Dashboard - Booking
 *     summary: Booking - Monthly Actual (Branch & Dealer)
 *     description: Retrieves monthly actual booking counts split by branch, dealer, and combined total from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *     responses:
 *       200:
 *         description: Successfully retrieved monthly actual booking totals.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/dashboard/mnt_bkgActual', authenticate, async (req, res) => {
    try {

        // 1. Get query parameters from the request URL
        const { month, year } = req.query;

        // Fallback defaults if parameters are missing from the URL call
        // const queryMonth = month || '05';
        // const queryYear = year || '2025';
        const parsedMonth = parseInt(month, 10) || '05';
        const parsedYear = parseInt(year, 10) || '2025';

        // To calculate query time taken
        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().input('monthParam', parseInt(parsedMonth))
            .input('yearParam', parseInt(parsedYear)).query(`
SELECT COUNT(*) AS total_bkg_month
FROM [DM_SILVER].[CRKPI].[Booking]
WHERE MONTH(BOOKING_DATE) = @monthParam
  AND YEAR(BOOKING_DATE) = @yearParam;
`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2)


        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/dashboard/mnt_bkgActual  Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] failed: /api/dashboard/mnt_bkgActual " + err.message);
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});



/**
 * @openapi
 * /api/dashboard/mnt_bkgTarget2:
 *   get:
 *     tags:
 *       - Dashboard - Booking
 *     summary: Booking - Monthly Target (Oracle)
 *     description: Retrieves the configured monthly booking target for a given month and year from Oracle bma_configuration_master.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: string
 *           default: '05'
 *         description: Two-digit month string (e.g. 05).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: string
 *           default: '2025'
 *         description: Target year (YYYY).
 *     responses:
 *       200:
 *         description: Successfully retrieved monthly booking target from Oracle.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Oracle database query error.
 */
//booking target
router.get('/api/dashboard/mnt_bkgTarget2', authenticate, async (req, res) => {
    try {

        const { month, year } = req.query;

        const parsedMonth = month || '05';
        const parsedYear = year || '2025';


        const startTime = performance.now();
        const pool = await getOraclePool();   // pool object
        const conn = await pool.getConnection();
        const result = await conn.execute(`
                SELECT TO_NUMBER(sectionvalue) as target_bkg_month
                FROM bma_configuration_master
                WHERE configtype = 'BKG_TARGET'
                AND recordstatus = 'E'
                AND attr1 = :month
                AND attr2 = :year
            `,
            {
                month: parsedMonth,
                year: parsedYear
            },
            { outFormat: oracledb.OUT_FORMAT_OBJECT }
        );
        await conn.close();
        const duration = (performance.now() - startTime).toFixed(2);
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/dashboard/mnt_bkgTarget  Params: " + JSON.stringify(req.query));

        //res.json(result.rows);
        res.status(200).json({
            success: true,
            count: result.rows.length,
            data: result.rows
        });
    } catch (err) {
        console.error('Oracle error:', err);
        res.status(500).json({ error: err + '. Oracle query failed' });
    }
});


/**
 * @openapi
 * /api/dashboard/mnt_bkgTarget:
 *   get:
 *     tags:
 *       - Dashboard - Booking
 *     summary: Booking - Monthly Target
 *     description: Retrieves total monthly booking target for a given month and year from MS SQL FlatFile_Target.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *     responses:
 *       200:
 *         description: Successfully retrieved monthly booking target.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/dashboard/mnt_bkgTarget', authenticate, async (req, res) => {
    try {

        // 1. Get query parameters from the request URL
        const { month, year } = req.query;

        // Fallback defaults if parameters are missing from the URL call
        // const queryMonth = month || '05';
        // const queryYear = year || '2025';
        const parsedMonth = parseInt(month, 10) || '05';
        const parsedYear = parseInt(year, 10) || '2025';

        // To calculate query time taken
        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().input('monthParam', parseInt(parsedMonth))
            .input('yearParam', parseInt(parsedYear)).query(`
SELECT ISNULL(SUM(Target), 0) as 'TARGET_BKG_MONTH'
FROM [DM_BRONZE].[CRKPI].[FlatFile_Target]
WHERE YEAR = @yearParam
  AND MONTH = @monthParam
  --AND REGION = 'C1'
  AND Parameter = 'Booking'
`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2)


        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/dashboard/mnt_bkgTarget  Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] failed: /api/dashboard/mnt_bkgTarget " + err.message);
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});


/**
 * @openapi
 * /api/booking/mnt_ListActual:
 *   get:
 *     tags:
 *       - Booking
 *     summary: Monthly booking actual vs target by region
 *     description: Retrieves monthly actual (branch, dealer, and combined) and target bookings grouped by region with achievement percentages from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *     responses:
 *       200:
 *         description: Successfully retrieved regional booking performance.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
//booking List
router.get('/api/booking/mnt_ListActual', authenticate, async (req, res) => {
    try {

        // 1. Get query parameters from the request URL
        const { month, year } = req.query;

        // Fallback defaults if parameters are missing from the URL call
        // const queryMonth = month || '05';
        // const queryYear = year || '2025';
        const parsedMonth = parseInt(month, 10) || '05';
        const parsedYear = parseInt(year, 10) || '2025';

        // To calculate query time taken
        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().input('monthParam', parseInt(parsedMonth))
            .input('yearParam', parseInt(parsedYear)).query(`
WITH TargetData AS (
    SELECT 
        OTL2.Region_2 AS [REGION],
        SUM(TRY_CAST(TR2.Target AS INT)) AS TARGET_BKG_COUNT
    FROM DM_BRONZE.crkpi.FlatFile_Target TR2 
    JOIN DM_GOLD.crkpi.OUTLET_TYPE OTL2 
        ON TR2.[Outlet Code] = OTL2.SLS_CODE 
    WHERE TR2.Parameter = 'Booking' 
      AND TR2.Month = @monthParam 
      AND TR2.Year = @yearParam
    GROUP BY OTL2.Region_2
),
ActualData AS (
    SELECT 
        OTL2.Region_2 AS [REGION],
        COUNT(*) AS ACTUAL_BKG_COUNT
    FROM [DM_SILVER].[CRKPI].[Booking] AC2
    JOIN DM_GOLD.crkpi.OUTLET_TYPE OTL2 
        ON AC2.SALES_CENTER_CODE = OTL2.SLS_CODE 
    WHERE MONTH(AC2.BOOKING_DATE) = @monthParam
      AND YEAR(AC2.BOOKING_DATE) = @yearParam
    GROUP BY OTL2.Region_2
)
SELECT 
    -- Resolves region across targets and actuals
    COALESCE(t.[REGION], a.[REGION]) AS [REGION],
    
    CASE COALESCE(t.[REGION], a.[REGION])
        WHEN 'C1'  THEN 'Central 1'
        WHEN 'C2'  THEN 'Central 2'
        WHEN 'EC1' THEN 'East Coast 1'
        WHEN 'EC2' THEN 'East Coast 2'
        WHEN 'EM'  THEN 'East Malaysia'
        WHEN 'N'   THEN 'Northern'
        WHEN 'S'   THEN 'Southern'
        WHEN 'FMD' THEN 'FMD'
        ELSE COALESCE(t.[REGION], a.[REGION]) 
    END AS REGION_NAME,

    ISNULL(t.TARGET_BKG_COUNT, 0) AS TARGET_BKG_COUNT,
    ISNULL(a.ACTUAL_BKG_COUNT, 0) AS ACTUAL_BKG_COUNT,
    
    -- 1. No Decimal Places
    CASE 
        WHEN ISNULL(t.TARGET_BKG_COUNT, 0) = 0 THEN 0
        ELSE CAST(ROUND((ISNULL(a.ACTUAL_BKG_COUNT, 0) * 100.0) / t.TARGET_BKG_COUNT, 0) AS INT)
    END AS BKG_PCTG,

    -- 2. One Decimal Place
    CASE 
        WHEN ISNULL(t.TARGET_BKG_COUNT, 0) = 0 THEN 0.0
        ELSE CAST((ISNULL(a.ACTUAL_BKG_COUNT, 0) * 100.0) / t.TARGET_BKG_COUNT AS DECIMAL(10,1))
    END AS BKG_PCTG_1,

    -- 3. Two Decimal Places
    CASE 
        WHEN ISNULL(t.TARGET_BKG_COUNT, 0) = 0 THEN 0.00
        ELSE CAST((ISNULL(a.ACTUAL_BKG_COUNT, 0) * 100.0) / t.TARGET_BKG_COUNT AS DECIMAL(10,2))
    END AS BKG_PCTG_2

FROM TargetData t
FULL OUTER JOIN ActualData a 
    ON t.[REGION] = a.[REGION]

ORDER BY 
    CASE WHEN COALESCE(t.[REGION], a.[REGION]) = 'FMD' THEN 1 ELSE 0 END ASC, 
    COALESCE(t.[REGION], a.[REGION]) ASC;
`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2)


        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/booking/mnt_ListActual  Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] failed: /api/booking/mnt_ListActual " + err.message);
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});

/**
 * @openapi
 * /api/booking/mnt_ListActualx:
 *   get:
 *     tags:
 *       - Booking
 *     summary: Monthly booking actual vs target by region (cross-platform)
 *     description: Combines regional booking targets from Oracle with actual branch and dealer bookings from MS SQL Server and calculates achievement percentages.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: string
 *           default: '05'
 *         description: Month string (e.g. 05).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: string
 *           default: '2025'
 *         description: Target year (YYYY).
 *     responses:
 *       200:
 *         description: Successfully retrieved cross-platform regional booking performance.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Cross-platform database query error.
 */
router.get('/api/booking/mnt_ListActualx', authenticate, async (req, res) => {
    let oracleConn;
    try {
        const { month, year } = req.query;

        // Maintain string versions for Oracle attributes and integers for MSSQL functions
        const stringMonth = month || '05';
        const stringYear = year || '2025';
        const intMonth = parseInt(stringMonth, 10);
        const intYear = parseInt(stringYear, 10);

        const startTime = performance.now();

        // ==========================================
        // STEP 1: FETCH TARGET DATA FROM ORACLE
        // ==========================================
        const oraclePool = await getOraclePool();
        oracleConn = await oraclePool.getConnection();
        const oracleResult = await oracleConn.execute(`
                SELECT 
                    attr3 as region_code, -- Assuming your ATTR3 contains the 'C1', 'C2' codes to map safely
                    TO_NUMBER(sectionvalue) as target_bkg_month
                FROM bma_configuration_master
                WHERE configtype = 'TGT_OUTLET'
                AND sectionname = 'BKG_TARGET_OUTLET'
                AND recordstatus = 'E'
                AND attr1 = :month
                AND attr2 = :year
            `,
            { month: stringMonth, year: stringYear },
            { outFormat: oracledb.OUT_FORMAT_OBJECT }
        );
        await oracleConn.close();

        // ==========================================
        // STEP 2: FETCH ACTUAL DATA FROM MSSQL
        // ==========================================
        const mssqlPool = await getMssqlPool();
        const mssqlResult = await mssqlPool.request()
            .input('monthParam', intMonth)
            .input('yearParam', intYear)
            .query(`
SELECT 
    OTL2.REGION_2 AS [REGION],
    CASE OTL2.REGION_2
        WHEN 'C1'  THEN 'Central 1'
        WHEN 'C2'  THEN 'Central 2'
        WHEN 'EC1' THEN 'East Coast 1'
        WHEN 'EC2' THEN 'East Coast 2'
        WHEN 'EM'  THEN 'East Malaysia'
        WHEN 'N'   THEN 'Northern'
        WHEN 'S'   THEN 'Southern'
        WHEN 'FMD' THEN 'FMD' 
        ELSE OTL2.REGION_2
    END AS REGION_NAME,
    COUNT(*) AS ACTUAL_BKG_COUNT
FROM [DM_SILVER].[CRKPI].[Booking] AC2
JOIN DM_GOLD.crkpi.OUTLET_TYPE OTL2 
    ON AC2.SALES_CENTER_CODE = OTL2.SLS_CODE 
WHERE MONTH(AC2.BOOKING_DATE) = @monthParam
  AND YEAR(AC2.BOOKING_DATE) = @yearParam
GROUP BY OTL2.REGION_2
ORDER BY 
    CASE WHEN OTL2.REGION_2 = 'FMD' THEN 1 ELSE 0 END ASC, OTL2.REGION_2 ASC;
`);

        // ==========================================
        // STEP 3: COMBINE DATA STREAMS & CALCULATE PERCENTAGES
        // ==========================================
        const combinedData = mssqlResult.recordset.map(mssqlRow => {
            // Find a match inside Oracle records (node-oracledb properties are UPPERCASE)
            const targetMatch = oracleResult.rows.find(
                oracleRow => oracleRow.REGION_CODE === mssqlRow.REGION
            );

            const targetValue = targetMatch ? targetMatch.TARGET_BKG_MONTH : 0;
            const actualValue = mssqlRow.ACTUAL_BKG_COUNT || 0;

            // Calculate percentage safely to prevent division by zero errors
            let percentage = 0;
            if (targetValue > 0) {
                percentage = (actualValue / targetValue) * 100;
            }

            return {
                ...mssqlRow,
                TARGET_BKG_COUNT: targetValue,
                // Fixed format outputs as strings based on your precision requirements
                BKG_PCTG: percentage.toFixed(0), // No decimal places
                BKG_PCTG_1: percentage.toFixed(1), // 1 decimal point
                BKG_PCTG_2: percentage.toFixed(2)  // 2 decimal points
            };
        });


        const duration = (performance.now() - startTime).toFixed(2);
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/booking/mnt_ListActual  Params: " + JSON.stringify(req.query));

        res.status(200).json({
            success: true,
            count: combinedData.length,
            data: combinedData
        });

    } catch (err) {
        if (oracleConn) {
            try { await oracleConn.close(); } catch (e) { console.error(e); }
        }
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] failed: /api/booking/mnt_ListActual " + err.message);
        res.status(500).json({
            success: false,
            message: 'Database query execution failed cross-platform',
            error: err.message
        });
    }
});


/**
 * @openapi
 * /api/booking/mnt_ListActual_temp:
 *   get:
 *     tags:
 *       - Booking
 *     summary: Temporary regional dealer booking count (Oracle)
 *     description: Retrieves temporary dealer booking counts grouped by region from Oracle ordermaster.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: string
 *           default: '05'
 *         description: Month string (e.g. 05).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: string
 *           default: '2025'
 *         description: Target year (YYYY).
 *     responses:
 *       200:
 *         description: Successfully retrieved regional booking counts.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Oracle database query error.
 */
router.get('/api/booking/mnt_ListActual_temp', authenticate, async (req, res) => {
    try {

        const { month, year } = req.query;

        const parsedMonth = month || '05';
        const parsedYear = year || '2025';


        const startTime = performance.now();
        const pool = await getOraclePool();   // pool object
        const conn = await pool.getConnection();
        const result = await conn.execute(`
SELECT 
    btd.region_2 AS region,
    CASE btd.region_2
        WHEN 'C1'  THEN 'Central 1'
        WHEN 'C2'  THEN 'Central 2'
        WHEN 'EC1' THEN 'East Coast 1'
        WHEN 'EC2' THEN 'East Coast 2'
        WHEN 'EM'  THEN 'East Malaysia'
        WHEN 'N'   THEN 'Northern'
        WHEN 'S'   THEN 'Southern'
        WHEN 'FMD' THEN 'FMD' 
        ELSE btd.region_2
    END AS region_name,
    TO_NUMBER(COUNT(*)) AS actual_bkg_count, 
    0 AS target_bkg_count, 
    '0' AS bkg_pctg, 
    '0.0' AS bkg_pctg_1, 
    '0.00' AS bkg_pctg_2
FROM ordermaster om, bma_temp_dealermaster btd
WHERE om.bookingdate >= '1-jul-2025'
  AND om.bookingdate < '1-aug-2025'
  AND orderstatus NOT IN ('NEW','VOID')
  AND om.compcode = btd.sls_code
  AND (1=1 or 1 = :month)
  AND (1=1 or 1 = :year)
GROUP BY 
    btd.region_2,
    CASE btd.region_2
        WHEN 'C1'  THEN 'Central 1'
        WHEN 'C2'  THEN 'Central 2'
        WHEN 'EC1' THEN 'East Coast 1'
        WHEN 'EC2' THEN 'East Coast 2'
        WHEN 'EM'  THEN 'East Malaysia'
        WHEN 'N'   THEN 'Northern'
        WHEN 'S'   THEN 'Southern'
        WHEN 'FMD' THEN 'FMD' 
        ELSE btd.region_2
    END
            `,
            {
                month: parsedMonth,
                year: parsedYear
            },
            { outFormat: oracledb.OUT_FORMAT_OBJECT }
        );
        await conn.close();
        const duration = (performance.now() - startTime).toFixed(2);
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/dashboard/mnt_ListActual_temp  Params: " + JSON.stringify(req.query));

        //res.json(result.rows);
        res.status(200).json({
            success: true,
            count: result.rows.length,
            data: result.rows
        });
    } catch (err) {
        console.error('Oracle error:', err);
        res.status(500).json({ error: err + '. Oracle query failed' });
    }
});


/**
 * @openapi
 * /api/booking/mnt_ListActual_ora:
 *   get:
 *     tags:
 *       - Booking
 *     summary: Monthly actual bookings by region (Oracle)
 *     description: Retrieves monthly actual branch and dealer bookings grouped by region directly from Oracle.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: string
 *           default: '05'
 *         description: Month number or two-digit string (e.g. 05).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: string
 *           default: '2025'
 *         description: Target year (YYYY).
 *     responses:
 *       200:
 *         description: Successfully retrieved monthly regional bookings from Oracle.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Oracle database query error.
 */
router.get('/api/booking/mnt_ListActual_ora', authenticate, async (req, res) => {
    try {

        const { month, year } = req.query;
        const parsedMonth = month || '05';
        const parsedYear = year || '2025';

        const startDate = new Date(parsedYear, parsedMonth - 1, 1);
        const endDate = new Date(parsedYear, parsedMonth, 1); // Automatically wraps to next month

        // Call oracle date formatter
        const parsedStartDate = formatOracleDate(startDate); // "1-MAY-2025"
        const parsedEndDate = formatOracleDate(endDate);     // "1-JUN-2025"

        // console.log(parsedStartDate);
        // console.log(parsedEndDate);

        const startTime = performance.now();
        const pool = await getOraclePool();   // pool object
        const conn = await pool.getConnection();
        const result = await conn.execute(`
SELECT 
    region,
    region_name,
    SUM(actual_bkg_count) AS actual_bkg_count,
    SUM(target_bkg_count) AS target_bkg_count,
    0 AS bkg_pctg, 
    0.0 AS bkg_pctg_1, 
    0.00 AS bkg_pctg_2
FROM (
    -- QUERY 1: Branch
    SELECT 
        btd.region_2 AS region,
        CASE btd.region_2
            WHEN 'C1'  THEN 'Central 1'
            WHEN 'C2'  THEN 'Central 2'
            WHEN 'EC1' THEN 'East Coast 1'
            WHEN 'EC2' THEN 'East Coast 2'
            WHEN 'EM'  THEN 'East Malaysia'
            WHEN 'N'   THEN 'Northern'
            WHEN 'S'   THEN 'Southern'
            WHEN 'FMD' THEN 'FMD' 
            ELSE btd.region_2
        END AS region_name, 
        COUNT(*) AS actual_bkg_count,      
        0 AS target_bkg_count
    FROM sndsv_booking_details bdl, bma_temp_dealermaster btd
    --WHERE EXTRACT(YEAR FROM bdl.firmed_booking_date) = :year
    --  AND EXTRACT(MONTH FROM bdl.firmed_booking_date) = :month
    WHERE bdl.firmed_booking_date >= :startDate
      AND bdl.firmed_booking_date < :endDate
      AND bdl.booking_status NOT IN ('TB','CB','WAIT')
      AND bdl.sales_center_code = btd.sls_code
    GROUP BY btd.region_2

    UNION ALL

    -- QUERY 2: Dealer
    SELECT 
        btd.region_2 AS region,
        CASE btd.region_2
            WHEN 'C1'  THEN 'Central 1'
            WHEN 'C2'  THEN 'Central 2'
            WHEN 'EC1' THEN 'East Coast 1'
            WHEN 'EC2' THEN 'East Coast 2'
            WHEN 'EM'  THEN 'East Malaysia'
            WHEN 'N'   THEN 'Northern'
            WHEN 'S'   THEN 'Southern'
            WHEN 'FMD' THEN 'FMD' 
            ELSE btd.region_2
        END AS region_name,
        COUNT(*) AS actual_bkg_count, 
        0 AS target_bkg_count
    FROM ordermaster om, bma_temp_dealermaster btd
    -- WHERE EXTRACT(YEAR FROM om.bookingdate) = :year
      -- AND EXTRACT(MONTH FROM om.bookingdate) = :month
      -- AND EXTRACT(YEAR FROM om.orderdatetime) = :year
      -- AND EXTRACT(MONTH FROM om.orderdatetime) = :month
      WHERE om.bookingdate >= :startDate
      AND om.bookingdate < :endDate
      AND orderstatus NOT IN ('NEW','VOID')
      AND om.compcode = btd.sls_code
    GROUP BY btd.region_2
)
GROUP BY region, region_name
ORDER BY region
            `,
            {
                // month: parsedMonth,
                // year: parsedYear,
                startDate: parsedStartDate,
                endDate: parsedEndDate,
            },
            { outFormat: oracledb.OUT_FORMAT_OBJECT }
        );
        await conn.close();
        const duration = (performance.now() - startTime).toFixed(2);
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/booking/mnt_ListActual_ora  Params: " + JSON.stringify(req.query));

        //res.json(result.rows);
        res.status(200).json({
            success: true,
            count: result.rows.length,
            data: result.rows
        });
    } catch (err) {
        console.error('Oracle error:', err);
        res.status(500).json({ error: err + '. Oracle query failed' });
    }
});


/**
 * @openapi
 * /api/booking/mnt_listRegionOutlet:
 *   get:
 *     tags:
 *       - Booking
 *     summary: Monthly booking actual vs target by outlet in a region
 *     description: Retrieves monthly actual (branch, dealer, and combined) and target bookings with achievement percentages for outlets within a region from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *       - in: query
 *         name: region
 *         required: false
 *         schema:
 *           type: string
 *           default: C1
 *         description: Region code (e.g. C1, C2, EC1, EC2, EM, N, S, FMD).
 *     responses:
 *       200:
 *         description: Successfully retrieved outlet booking performance for the region.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/booking/mnt_listRegionOutlet', authenticate, async (req, res) => {
    try {
        const { month, year, region } = req.query;

        const parsedMonth = parseInt(month, 10) || '05';
        const parsedYear = parseInt(year, 10) || '2025';
        const parsedRegion = region || 'C1';

        // console.log(parsedRegion);

        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().input('monthParam', parseInt(parsedMonth))
            .input('yearParam', parseInt(parsedYear)).input('regionParam', parsedRegion).query(`
WITH TargetData AS (
    SELECT 
        OTL2.Region_2 AS [REGION],
        TR2.[Outlet Code] AS OUTLET_CODE,
        OTL2.SLS_COMP_NAME AS OUTLET_NAME,
        SUM(TRY_CAST(TR2.Target AS INT)) AS TARGET_BKG_COUNT
    FROM DM_BRONZE.crkpi.FlatFile_Target TR2 
    JOIN DM_GOLD.crkpi.OUTLET_TYPE OTL2 
        ON TR2.[Outlet Code] = OTL2.SLS_CODE 
    WHERE TR2.Parameter = 'Booking' 
      AND TR2.Month = @monthParam
      AND TR2.Year = @yearParam
      AND OTL2.OUTLET_ACTIVE = 'Active'
      AND OTL2.REGION_2 = @regionParam
    GROUP BY OTL2.Region_2, TR2.[Outlet Code], OTL2.SLS_COMP_NAME
),
ActualData AS (
    SELECT 
        OTL2.Region_2 AS [REGION],
        OTL2.SLS_CODE AS OUTLET_CODE,
        OTL2.SLS_COMP_NAME AS OUTLET_NAME,
        COUNT(*) AS ACTUAL_BKG_COUNT
    FROM [DM_SILVER].[CRKPI].[Booking] AC2
    JOIN DM_GOLD.crkpi.OUTLET_TYPE OTL2 
        ON AC2.SALES_CENTER_CODE = OTL2.SLS_CODE 
    WHERE MONTH(AC2.BOOKING_DATE) = @monthParam
      AND YEAR(AC2.BOOKING_DATE) = @yearParam
      AND OTL2.REGION_2 = @regionParam
    GROUP BY OTL2.Region_2, OTL2.SLS_CODE, OTL2.SLS_COMP_NAME
)
SELECT 
    -- Resolves region and outlet attributes safely across targets and actuals
    COALESCE(t.[REGION], a.[REGION]) AS [REGION],
    COALESCE(t.OUTLET_CODE, a.OUTLET_CODE) AS OUTLET_CODE,
    COALESCE(a.OUTLET_NAME, t.OUTLET_NAME, 'No Name Registered') AS OUTLET_NAME,
    
    ISNULL(t.TARGET_BKG_COUNT, 0) AS TARGET_BKG_COUNT,
    ISNULL(a.ACTUAL_BKG_COUNT, 0) AS ACTUAL_BKG_COUNT,

    -- 1. No Decimal Places
    CASE 
        WHEN ISNULL(t.TARGET_BKG_COUNT, 0) = 0 THEN 0
        ELSE CAST(ROUND((ISNULL(a.ACTUAL_BKG_COUNT, 0) * 100.0) / t.TARGET_BKG_COUNT, 0) AS INT)
    END AS BKG_PCTG,
    -- 2. One Decimal Place
    CASE 
        WHEN ISNULL(t.TARGET_BKG_COUNT, 0) = 0 THEN 0.0
        ELSE CAST((ISNULL(a.ACTUAL_BKG_COUNT, 0) * 100.0) / t.TARGET_BKG_COUNT AS DECIMAL(10,1))
    END AS BKG_PCTG_1,
    -- 3. Two Decimal Places
    CASE 
        WHEN ISNULL(t.TARGET_BKG_COUNT, 0) = 0 THEN 0.00
        ELSE CAST((ISNULL(a.ACTUAL_BKG_COUNT, 0) * 100.0) / t.TARGET_BKG_COUNT AS DECIMAL(10,2))
    END AS BKG_PCTG_2
FROM TargetData t
FULL OUTER JOIN ActualData a 
    ON t.OUTLET_CODE = a.OUTLET_CODE
ORDER BY BKG_PCTG_2 DESC;
`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2);

        // To change 'Veh Br - ' to 'PSSB' 
        const updatedRecords = result.recordset.map(item => {
            if (item.OUTLET_NAME && item.OUTLET_NAME.startsWith('Veh Br-')) {
                return {
                    ...item,
                    OUTLET_NAME: item.OUTLET_NAME.replace('Veh Br-', 'PSSB ')
                };
            }
            return item;
        });

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/booking/mnt_listRegionOutlet Params: " + JSON.stringify(req.query));




        // Ori
        /* res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        }); */


        // Modified JSON
        res.status(200).json({
            success: true,
            count: updatedRecords.length,
            data: updatedRecords
        });

    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});


/*
router.get('/api/booking/mnt_listRegionOutlet_ora',authenticate, async (req, res) => {
    try {

        const { month, year, region } = req.query;

        const parsedMonth = month || '05';
        const parsedYear = year || '2025';
        const parsedRegion = region || 'C1';


        const startTime = performance.now();
        const pool = await getOraclePool();   // pool object
        const conn = await pool.getConnection();
        const result = await conn.execute(`
select  btd.region_2 as region, sls_code as outlet_code, sls_comp_name as outlet_name,
        count(*)  AS actual_bkg_count, 0 as target_bkg_count, 0 as bkg_pctg, 0.0 as bkg_pctg_1, 0.00 as bkg_pctg_2
from ordermaster om, bma_temp_dealermaster btd
WHERE EXTRACT(YEAR FROM om.bookingdate) = :year
  AND EXTRACT(MONTH FROM om.bookingdate) = :month
  AND EXTRACT(YEAR FROM om.orderdatetime) = :year
  AND EXTRACT(MONTH FROM om.orderdatetime) = :month
  AND om.orderstatus NOT IN ('NEW','VOID')
  AND om.compcode = btd.sls_code
  AND btd.region_2 = :region
  GROUP BY btd.region_2, sls_code, sls_comp_name--, d.description
UNION
SELECT 
    btd.region_2 AS region, btd.sls_code as outlet_code, btd.sls_comp_name,
    COUNT(*) AS actual_bkg_count,      
    0 as target_bkg_count, 0 as bkg_pctg, 0.0 as bkg_pctg_1, 0.00 as bkg_pctg_2
FROM sndsv_booking_details bdl, bma_temp_dealermaster btd
WHERE EXTRACT(YEAR FROM bdl.firmed_booking_date) = :year
  AND EXTRACT(MONTH FROM bdl.firmed_booking_date) = :month
  AND bdl.booking_status NOT IN ('TB','CB','WAIT')
  AND bdl.sales_center_code = btd.sls_code
  AND btd.region_2 = :region
GROUP BY btd.region_2, sls_code, sls_comp_name
ORDER BY ACTUAL_BKG_COUNT DESC
            `,
            {
                month: parsedMonth,
                year: parsedYear,
                region: parsedRegion
            },
            { outFormat: oracledb.OUT_FORMAT_OBJECT }
        );
        await conn.close();
        const duration = (performance.now() - startTime).toFixed(2);
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/booking/mnt_listRegionOutlet_ora  Params: " + JSON.stringify(req.query));

        //res.json(result.rows);
        res.status(200).json({
            success: true,
            count: result.rows.length,
            data: result.rows
        });
    } catch (err) {
        console.error('Oracle error:', err);
        res.status(500).json({ error: err + '. Oracle query failed' });
    }
});
*/

/**
 * @openapi
 * /api/booking/mnt_listModelOutlet:
 *   get:
 *     tags:
 *       - Booking
 *     summary: Monthly booking actual vs target by model for an outlet
 *     description: Retrieves monthly actual (branch, dealer, and combined) and target bookings grouped by vehicle model for a specific outlet from MS SQL Server.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *       - in: query
 *         name: region
 *         required: false
 *         schema:
 *           type: string
 *           default: C1
 *         description: Region code.
 *       - in: query
 *         name: outletcode
 *         required: false
 *         schema:
 *           type: string
 *           default: '522105'
 *         description: Sales center / outlet code.
 *     responses:
 *       200:
 *         description: Successfully retrieved model booking performance for the outlet.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/booking/mnt_listModelOutlet', authenticate, async (req, res) => {
    try {
        const { month, year, region, outletcode } = req.query;

        const parsedMonth = parseInt(month, 10) || '05';
        const parsedYear = parseInt(year, 10) || '2025';
        const parsedRegion = region || 'C1';
        const parsedOutletCode = outletcode || '522105';

        // console.log(parsedRegion);

        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().input('monthParam', parseInt(parsedMonth))
            .input('yearParam', parseInt(parsedYear)).input('regionParam', parsedRegion).input('outletCodeParam', parsedOutletCode).query(`
WITH TargetData AS (
    SELECT 
        OTL2.Region_2 AS [REGION],
        TR2.[Outlet Code] AS OUTLET_CODE,
        OTL2.SLS_COMP_NAME AS OUTLET_NAME,
        -- Merge AXIA E into AXIA
        CASE 
            WHEN LTRIM(RTRIM(TR2.Model)) = 'AXIA E' THEN 'AXIA'
            ELSE LTRIM(RTRIM(TR2.Model))
        END AS [MODEL],
        SUM(TRY_CAST(TR2.Target AS INT)) AS TARGET_BKG_COUNT
    FROM DM_BRONZE.crkpi.FlatFile_Target TR2 
    JOIN DM_GOLD.crkpi.OUTLET_TYPE OTL2 
        ON TR2.[Outlet Code] = OTL2.SLS_CODE 
    WHERE TR2.Parameter = 'Booking' 
      AND TR2.Month = @monthParam
      AND TR2.Year = @yearParam
      AND OTL2.OUTLET_ACTIVE = 'Active'
      AND TR2.[Outlet Code] = @outletCodeParam
    GROUP BY 
        OTL2.Region_2, 
        TR2.[Outlet Code], 
        OTL2.SLS_COMP_NAME,
        CASE 
            WHEN LTRIM(RTRIM(TR2.Model)) = 'AXIA E' THEN 'AXIA'
            ELSE LTRIM(RTRIM(TR2.Model))
        END
),
ActualData AS (
    SELECT 
        OTL2.Region_2 AS [REGION],
        AC2.SALES_CENTER_CODE AS OUTLET_CODE,
        OTL2.SLS_COMP_NAME AS OUTLET_NAME,
        CASE 
            WHEN AC2.VML_MANUFACTURING_CODE IN ('BD3GZ', 'BD3GZ1', 'BD5XZ', 'BD5VZ') THEN 'MYVI'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('BP5HZ', 'BP5VZ', 'BP5XZ') THEN 'ALZA'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('CG1XZ', 'CG1SZ', 'CG1GZ', 'CG1VZ') THEN 'AXIA'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('AQ1GZ2', 'AQ1GX2', 'AQ3XZ1', 'AQ3VZ1') THEN 'BEZZA'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('W5XZ2', 'W5VZ1', 'W5VZ2') THEN 'ARUZ'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('U1XZ', 'U1HZ', 'U1VZ') THEN 'ATIVA'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('Y5XZ', 'Y5HZ') THEN 'TRAZ'
            ELSE 'UNKNOWN'
        END AS [MODEL],
        COUNT(*) AS ACTUAL_BKG_COUNT
    FROM [DM_SILVER].[CRKPI].[Booking] AC2
    JOIN DM_GOLD.crkpi.OUTLET_TYPE OTL2 
        ON AC2.SALES_CENTER_CODE = OTL2.SLS_CODE
    WHERE MONTH(AC2.BOOKING_DATE) = TRY_CAST(@monthParam AS INT)
      AND YEAR(AC2.BOOKING_DATE) = TRY_CAST(@yearParam AS INT)
      AND AC2.SALES_CENTER_CODE = @outletCodeParam
    GROUP BY 
        OTL2.Region_2,
        AC2.SALES_CENTER_CODE,
        OTL2.SLS_COMP_NAME,
        CASE 
            WHEN AC2.VML_MANUFACTURING_CODE IN ('BD3GZ', 'BD3GZ1', 'BD5XZ', 'BD5VZ') THEN 'MYVI'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('BP5HZ', 'BP5VZ', 'BP5XZ') THEN 'ALZA'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('CG1XZ', 'CG1SZ', 'CG1GZ', 'CG1VZ') THEN 'AXIA'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('AQ1GZ2', 'AQ1GX2', 'AQ3XZ1', 'AQ3VZ1') THEN 'BEZZA'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('W5XZ2', 'W5VZ1', 'W5VZ2') THEN 'ARUZ'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('U1XZ', 'U1HZ', 'U1VZ') THEN 'ATIVA'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('Y5XZ', 'Y5HZ') THEN 'TRAZ'
            ELSE 'UNKNOWN'
        END
)
SELECT 
    COALESCE(t.[REGION], a.[REGION]) AS [REGION],
    COALESCE(t.OUTLET_CODE, a.OUTLET_CODE) AS OUTLET_CODE,
    COALESCE(a.OUTLET_NAME, t.OUTLET_NAME, 'No Name Registered') AS OUTLET_NAME,
    COALESCE(t.[MODEL], a.[MODEL]) AS [MODEL],
    
    ISNULL(t.TARGET_BKG_COUNT, 0) AS TARGET_BKG_COUNT,
    ISNULL(a.ACTUAL_BKG_COUNT, 0) AS ACTUAL_BKG_COUNT,
    
    -- 1. No Decimal Places
    CASE 
        WHEN ISNULL(t.TARGET_BKG_COUNT, 0) = 0 THEN 0
        ELSE CAST(ROUND((ISNULL(a.ACTUAL_BKG_COUNT, 0) * 100.0) / t.TARGET_BKG_COUNT, 0) AS INT)
    END AS BKG_PCTG,

    -- 2. One Decimal Place
    CASE 
        WHEN ISNULL(t.TARGET_BKG_COUNT, 0) = 0 THEN 0.0
        ELSE CAST((ISNULL(a.ACTUAL_BKG_COUNT, 0) * 100.0) / t.TARGET_BKG_COUNT AS DECIMAL(10,1))
    END AS BKG_PCTG_1,

    -- 3. Two Decimal Places
    CASE 
        WHEN ISNULL(t.TARGET_BKG_COUNT, 0) = 0 THEN 0.00
        ELSE CAST((ISNULL(a.ACTUAL_BKG_COUNT, 0) * 100.0) / t.TARGET_BKG_COUNT AS DECIMAL(10,2))
    END AS BKG_PCTG_2

FROM TargetData t
FULL OUTER JOIN ActualData a 
    ON t.OUTLET_CODE = a.OUTLET_CODE AND t.[MODEL] = a.[MODEL]
WHERE COALESCE(t.[MODEL], a.[MODEL]) <> 'UNKNOWN'

ORDER BY BKG_PCTG_2 DESC;
`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2);

        // To change 'Veh Br - ' to 'PSSB' 
        const updatedRecords = result.recordset.map(item => {
            if (item.OUTLET_NAME && item.OUTLET_NAME.startsWith('Veh Br-')) {
                return {
                    ...item,
                    OUTLET_NAME: item.OUTLET_NAME.replace('Veh Br-', 'PSSB ')
                };
            }
            return item;
        });

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/booking/mnt_listModelOutlet Params: " + JSON.stringify(req.query));




        // Ori
        /* res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        }); */


        // Modified JSON
        res.status(200).json({
            success: true,
            count: updatedRecords.length,
            data: updatedRecords
        });

    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});


/*
router.get('/api/booking/mnt_listModelOutlet_ora',authenticate, async (req, res) => {
    try {

        const { month, year, outletcode } = req.query;

        const parsedMonth = month || '05';
        const parsedYear = year || '2025';
        const parsedOutletcode = outletcode || '522105';

        const startDate = new Date(parsedYear, parsedMonth - 1, 1);
        const endDate = new Date(parsedYear, parsedMonth, 1);

        // Call oracle date formatter
        const parsedStartDate = formatOracleDate(startDate); // "1-MAY-2025"
        const parsedEndDate = formatOracleDate(endDate);     // "1-JUN-2025"


        const startTime = performance.now();
        const pool = await getOraclePool();   // pool object
        const conn = await pool.getConnection();
        const result = await conn.execute(`
select  btd.region_2 as region, sls_code as outlet_code, sls_comp_name as outlet_name,
        TRIM(REGEXP_REPLACE(d.description, 'PERODUA|\(NEW\)', '', 1, 0, 'i')) AS model, 
        count(*)  AS actual_bkg_count, 0 as target_bkg_count, 0 as bkg_pctg, 0.0 as bkg_pctg_1, 0.00 as bkg_pctg_2
from ordermaster om, bma_temp_dealermaster btd,
        dna.sndsd_family_model_colors a, dna.sndsd_vehicle_colors b, dna.sndsd_family_models c, dna.sndsd_vehicle_family_groups d, dna.sndsd_vehicle_families e 
WHERE om.bookingdate >= :startDate
  AND om.bookingdate < :endDate
  AND om.orderstatus NOT IN ('NEW','VOID')
  AND om.compcode = btd.sls_code
  AND om.fmrid = a.id
  AND a.vcl_code = b.vcl_code
  AND a.fml_id = c.id
  AND e.vfp_id = d.id
  AND c.vfy_id = e.id 
  --AND d.description like '%AXIA%'
  AND d.code not in ('D87A')  --remove AXIA Rahmah (D87A)
  AND om.compcode = :outletcode
  GROUP BY btd.region_2, sls_code, sls_comp_name, d.description
--  ORDER BY actual_bkg_count DESC
UNION
SELECT  btd.region_2 as region, sls_code as outlet_code, sls_comp_name as outlet_name,
        TRIM(REGEXP_REPLACE(d.description, 'PERODUA|\\(NEW\\)', '', 1, 0, 'i')) AS model, 
        count(*)  AS actual_bkg_count, 0 as target_bkg_count, 0 as bkg_pctg, 0.0 as bkg_pctg_1, 0.00 as bkg_pctg_2
FROM    sndsv_booking_details bdl, bma_temp_dealermaster btd, dna.sndsd_family_model_colors a, dna.sndsd_vehicle_colors b,
        dna.sndsd_family_models c, dna.sndsd_vehicle_family_groups d, dna.sndsd_vehicle_families e 
WHERE bdl.sales_center_code = :outletcode
AND bdl.sales_center_code = btd.sls_code
AND bdl.booking_status = 'BOOK'
AND bdl.firmed_booking_date >= :startDate
AND bdl.firmed_booking_date < :endDate
AND bdl.booking_status NOT IN ('TB','CB','WAIT')
AND bdl.fmr_id = a.id
AND a.fml_id = c.id
AND e.vfp_id = d.id
AND c.vfy_id = e.id 
--AND d.description like '%AXIA%'
AND d.code not in ('D87A')  --remove AXIA Rahmah (D87A)
GROUP BY btd.region_2, sls_code, sls_comp_name, d.description
ORDER BY actual_bkg_count DESC
            `,
            {
                // month: parsedMonth,
                // year: parsedYear,
                outletcode: parsedOutletcode,
                startDate: parsedStartDate,
                endDate: parsedEndDate,
            },
            { outFormat: oracledb.OUT_FORMAT_OBJECT }
        );
        await conn.close();
        const duration = (performance.now() - startTime).toFixed(2);
        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/booking/mnt_listModelOutlet_ora  Params: " + JSON.stringify(req.query));

        //res.json(result.rows);
        res.status(200).json({
            success: true,
            count: result.rows.length,
            data: result.rows
        });
    } catch (err) {
        console.error('Oracle error:', err);
        res.status(500).json({ error: err + '. Oracle query failed' });
    }
});
*/

// Aded by Firdaus - 24/11/2026
router.get('/api/booking/month', authenticate, async (req, res) => {
    try {
        const { month, year } = req.query;

        const parsedMonth = parseInt(month, 10) || '05';
        const parsedYear = parseInt(year, 10) || '2025';

        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request().input('monthParam', parseInt(parsedMonth))
            .input('yearParam', parseInt(parsedYear)).query(`
SELECT COUNT(*) AS TOTAL_BKG_MONTH
  FROM [DM_SILVER].[CRKPI].[Booking]
  WHERE MONTH(BOOKING_DATE) = @monthParam
  AND YEAR(BOOKING_DATE) = @yearParam;
`);
        //res.json(result.recordset);
        const duration = (performance.now() - startTime).toFixed(2);

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/booking/month  Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: result.recordset.length,
            data: result.recordset
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }

});


/**
 * @openapi
 * /api/booking/mnt_RegionOutletSummary:
 *   get:
 *     tags:
 *       - Booking
 *     summary: Monthly booking summary for outlets in a region
 *     description: Retrieves total outlets, red-zone count, average achievement percentage, and top performing outlet for a region from DM_SILVER Booking.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *       - in: query
 *         name: region
 *         required: false
 *         schema:
 *           type: string
 *           default: C1
 *         description: Region code (e.g. C1, C2, EC1, EC2, EM, N, S, FMD).
 *     responses:
 *       200:
 *         description: Successfully retrieved regional booking outlet summary.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/booking/mnt_RegionOutletSummary', authenticate, async (req, res) => {
    try {
        const { month, year, region } = req.query;

        const parsedMonth = parseInt(month, 10) || 5;
        const parsedYear = parseInt(year, 10) || 2025;
        const parsedRegion = region || 'C1';

        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request()
            .input('monthParam', parsedMonth)
            .input('yearParam', parsedYear)
            .input('regionParam', parsedRegion)
            .query(`
WITH TargetData AS (
    SELECT 
        OTL2.Region_2 AS [REGION],
        TR2.[Outlet Code] AS OUTLET_CODE,
        OTL2.SLS_COMP_NAME AS OUTLET_NAME,
        SUM(TRY_CAST(TR2.Target AS INT)) AS TARGET_BKG_COUNT
    FROM DM_BRONZE.crkpi.FlatFile_Target TR2 
    JOIN DM_GOLD.crkpi.OUTLET_TYPE OTL2 
        ON TR2.[Outlet Code] = OTL2.SLS_CODE 
    WHERE TR2.Parameter = 'Booking' 
      AND TR2.Month = @monthParam
      AND TR2.Year = @yearParam
      AND OTL2.OUTLET_ACTIVE = 'Active'
      AND OTL2.REGION_2 = @regionParam
    GROUP BY OTL2.Region_2, TR2.[Outlet Code], OTL2.SLS_COMP_NAME
),
ActualData AS (
    SELECT 
        OTL2.Region_2 AS [REGION],
        OTL2.SLS_CODE AS OUTLET_CODE,
        OTL2.SLS_COMP_NAME AS OUTLET_NAME,
        COUNT(*) AS BKG_COUNT
    FROM [DM_SILVER].[CRKPI].[Booking] AC2
    JOIN DM_GOLD.crkpi.OUTLET_TYPE OTL2 
        ON AC2.SALES_CENTER_CODE = OTL2.SLS_CODE 
    WHERE MONTH(AC2.BOOKING_DATE) = @monthParam
      AND YEAR(AC2.BOOKING_DATE) = @yearParam
      AND OTL2.REGION_2 = @regionParam
    GROUP BY OTL2.Region_2, OTL2.SLS_CODE, OTL2.SLS_COMP_NAME
),
DetailedResults AS (
    SELECT 
        COALESCE(t.[REGION], a.[REGION]) AS [REGION],
        COALESCE(t.OUTLET_CODE, a.OUTLET_CODE) AS OUTLET_CODE,
        COALESCE(a.OUTLET_NAME, t.OUTLET_NAME, 'No Name Registered') AS OUTLET_NAME,
        ISNULL(t.TARGET_BKG_COUNT, 0) AS TARGET_BKG_COUNT,
        ISNULL(a.BKG_COUNT, 0) AS ACTUAL_BKG_COUNT,
        CASE 
            WHEN ISNULL(t.TARGET_BKG_COUNT, 0) = 0 THEN 0.00
            ELSE CAST((ISNULL(a.BKG_COUNT, 0) * 100.0) / t.TARGET_BKG_COUNT AS DECIMAL(10,2))
        END AS BKG_PCTG_2
    FROM TargetData t
    FULL OUTER JOIN ActualData a 
        ON t.OUTLET_CODE = a.OUTLET_CODE
),
RankedResults AS (
    SELECT 
        OUTLET_CODE,
        OUTLET_NAME,
        BKG_PCTG_2,
        COUNT(*) OVER() AS TOTAL_ROWS,
        AVG(CAST(BKG_PCTG_2 AS FLOAT)) OVER() AS AVERAGE_BKG_PCTG,
        SUM(CASE WHEN BKG_PCTG_2 < 50.00 THEN 1 ELSE 0 END) OVER() AS ROWS_BELOW_50,
        ROW_NUMBER() OVER(ORDER BY BKG_PCTG_2 DESC, ACTUAL_BKG_COUNT DESC) AS RowNum
    FROM DetailedResults
)
SELECT 
    TOTAL_ROWS,
    ROWS_BELOW_50,
    CAST(ROUND(AVERAGE_BKG_PCTG, 0) AS INT) AS AVERAGE_BKG_PCTG,
    CAST(AVERAGE_BKG_PCTG AS DECIMAL(10,1)) AS AVERAGE_BKG_PCTG_1,
    CAST(AVERAGE_BKG_PCTG AS DECIMAL(10,2)) AS AVERAGE_BKG_PCTG_2,
    OUTLET_CODE AS HIGHEST_OUTLET_CODE,
    OUTLET_NAME AS HIGHEST_OUTLET_NAME,
    BKG_PCTG_2 AS HIGHEST_BKG_PCTG
FROM RankedResults
WHERE RowNum = 1;
`);
        const duration = (performance.now() - startTime).toFixed(2);

        const updatedRecords = result.recordset.map(item => {
            if (item.HIGHEST_OUTLET_NAME && item.HIGHEST_OUTLET_NAME.startsWith('Veh Br-')) {
                return {
                    ...item,
                    HIGHEST_OUTLET_NAME: item.HIGHEST_OUTLET_NAME.replace('Veh Br-', 'PSSB ')
                };
            }
            return item;
        });

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/booking/mnt_RegionOutletSummary Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: updatedRecords.length,
            data: updatedRecords
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }
});


/**
 * @openapi
 * /api/booking/mnt_outletModelResult:
 *   get:
 *     tags:
 *       - Booking
 *     summary: Monthly booking model summary for an outlet
 *     description: Retrieves summary statistics (total models, count below 50%, average achievement percentage, and lowest-performing model) for a specific outlet from DM_SILVER Booking.
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: query
 *         name: month
 *         required: false
 *         schema:
 *           type: integer
 *           default: 5
 *         description: Month number (1-12).
 *       - in: query
 *         name: year
 *         required: false
 *         schema:
 *           type: integer
 *           default: 2025
 *         description: Target year (YYYY).
 *       - in: query
 *         name: region
 *         required: false
 *         schema:
 *           type: string
 *           default: C1
 *         description: Region code.
 *       - in: query
 *         name: outletcode
 *         required: false
 *         schema:
 *           type: string
 *           default: '522105'
 *         description: Sales center / outlet code.
 *     responses:
 *       200:
 *         description: Successfully retrieved outlet model booking summary metrics.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/DataListResponse'
 *       401:
 *         description: Unauthorized - Missing, invalid, or expired JWT token.
 *       500:
 *         description: Database connection or query error.
 */
router.get('/api/booking/mnt_outletModelResult', authenticate, async (req, res) => {
    try {
        const { month, year, region, outletcode } = req.query;

        const parsedMonth = parseInt(month, 10) || 5;
        const parsedYear = parseInt(year, 10) || 2025;
        const parsedRegion = region || 'C1';
        const parsedOutletCode = outletcode || '522105';

        const startTime = performance.now();
        const pool = await getMssqlPool();
        const result = await pool.request()
            .input('monthParam', parsedMonth)
            .input('yearParam', parsedYear)
            .input('regionParam', parsedRegion)
            .input('outletCodeParam', parsedOutletCode)
            .query(`
WITH TargetData AS (
    SELECT 
        OTL2.Region_2 AS [REGION],
        TR2.[Outlet Code] AS OUTLET_CODE,
        OTL2.SLS_COMP_NAME AS OUTLET_NAME,
        CASE 
            WHEN LTRIM(RTRIM(TR2.Model)) = 'AXIA E' THEN 'AXIA'
            ELSE LTRIM(RTRIM(TR2.Model))
        END AS [MODEL],
        SUM(TRY_CAST(TR2.Target AS INT)) AS TARGET_BKG_COUNT
    FROM DM_BRONZE.crkpi.FlatFile_Target TR2 
    JOIN DM_GOLD.crkpi.OUTLET_TYPE OTL2 
        ON TR2.[Outlet Code] = OTL2.SLS_CODE 
    WHERE TR2.Parameter = 'Booking' 
      AND TR2.Month = @monthParam
      AND TR2.Year = @yearParam
      AND OTL2.OUTLET_ACTIVE = 'Active'
      AND TR2.[Outlet Code] = @outletCodeParam
    GROUP BY 
        OTL2.Region_2, 
        TR2.[Outlet Code], 
        OTL2.SLS_COMP_NAME,
        CASE 
            WHEN LTRIM(RTRIM(TR2.Model)) = 'AXIA E' THEN 'AXIA'
            ELSE LTRIM(RTRIM(TR2.Model))
        END
),
ActualData AS (
    SELECT 
        OTL2.Region_2 AS [REGION],
        AC2.SALES_CENTER_CODE AS OUTLET_CODE,
        OTL2.SLS_COMP_NAME AS OUTLET_NAME,
        CASE 
            WHEN AC2.VML_MANUFACTURING_CODE IN ('BD3GZ', 'BD3GZ1', 'BD5XZ', 'BD5VZ') THEN 'MYVI'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('BP5HZ', 'BP5VZ', 'BP5XZ') THEN 'ALZA'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('CG1XZ', 'CG1SZ', 'CG1GZ', 'CG1VZ') THEN 'AXIA'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('AQ1GZ2', 'AQ1GX2', 'AQ3XZ1', 'AQ3VZ1') THEN 'BEZZA'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('W5XZ2', 'W5VZ1', 'W5VZ2') THEN 'ARUZ'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('U1XZ', 'U1HZ', 'U1VZ') THEN 'ATIVA'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('Y5XZ', 'Y5HZ') THEN 'TRAZ'
            ELSE 'UNKNOWN'
        END AS [MODEL],
        COUNT(*) AS ACTUAL_BKG_COUNT
    FROM [DM_SILVER].[CRKPI].[Booking] AC2
    JOIN DM_GOLD.crkpi.OUTLET_TYPE OTL2 
        ON AC2.SALES_CENTER_CODE = OTL2.SLS_CODE
    WHERE MONTH(AC2.BOOKING_DATE) = TRY_CAST(@monthParam AS INT)
      AND YEAR(AC2.BOOKING_DATE) = TRY_CAST(@yearParam AS INT)
      AND AC2.SALES_CENTER_CODE = @outletCodeParam
    GROUP BY 
        OTL2.Region_2,
        AC2.SALES_CENTER_CODE,
        OTL2.SLS_COMP_NAME,
        CASE 
            WHEN AC2.VML_MANUFACTURING_CODE IN ('BD3GZ', 'BD3GZ1', 'BD5XZ', 'BD5VZ') THEN 'MYVI'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('BP5HZ', 'BP5VZ', 'BP5XZ') THEN 'ALZA'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('CG1XZ', 'CG1SZ', 'CG1GZ', 'CG1VZ') THEN 'AXIA'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('AQ1GZ2', 'AQ1GX2', 'AQ3XZ1', 'AQ3VZ1') THEN 'BEZZA'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('W5XZ2', 'W5VZ1', 'W5VZ2') THEN 'ARUZ'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('U1XZ', 'U1HZ', 'U1VZ') THEN 'ATIVA'
            WHEN AC2.VML_MANUFACTURING_CODE IN ('Y5XZ', 'Y5HZ') THEN 'TRAZ'
            ELSE 'UNKNOWN'
        END
),
CalculatedData AS (
    SELECT 
        COALESCE(t.OUTLET_CODE, a.OUTLET_CODE) AS OUTLET_CODE,
        COALESCE(a.OUTLET_NAME, t.OUTLET_NAME, 'No Name Registered') AS OUTLET_NAME,
        COALESCE(t.[MODEL], a.[MODEL]) AS [MODEL],
        ISNULL(t.TARGET_BKG_COUNT, 0) AS TARGET_BKG_COUNT,
        ISNULL(a.ACTUAL_BKG_COUNT, 0) AS ACTUAL_BKG_COUNT,
        CASE 
            WHEN ISNULL(t.TARGET_BKG_COUNT, 0) = 0 THEN 0.0
            ELSE (ISNULL(a.ACTUAL_BKG_COUNT, 0) * 100.0) / t.TARGET_BKG_COUNT
        END AS BKG_PCTG
    FROM TargetData t
    FULL OUTER JOIN ActualData a 
        ON t.OUTLET_CODE = a.OUTLET_CODE AND t.[MODEL] = a.[MODEL]
    WHERE COALESCE(t.[MODEL], a.[MODEL]) <> 'UNKNOWN'
)
SELECT 
    OUTLET_CODE,
    MAX(OUTLET_NAME) AS OUTLET_NAME,
    COUNT(*) AS TOTAL_ROWS,
    SUM(CASE WHEN BKG_PCTG < 50 THEN 1 ELSE 0 END) AS ROWS_BELOW_50,
    CAST(ROUND(AVG(BKG_PCTG), 0) AS INT) AS AVERAGE_BKG_PCTG,
    CAST(AVG(BKG_PCTG) AS DECIMAL(10,1)) AS AVERAGE_BKG_PCTG_1,
    CAST(AVG(BKG_PCTG) AS DECIMAL(10,2)) AS AVERAGE_BKG_PCTG_2,
    (SELECT TOP 1 [MODEL] FROM CalculatedData ORDER BY BKG_PCTG ASC, [MODEL] ASC) AS LOWEST_MODEL
FROM CalculatedData
GROUP BY OUTLET_CODE;
`);
        const duration = (performance.now() - startTime).toFixed(2);

        const updatedRecords = result.recordset.map(item => {
            if (item.OUTLET_NAME && item.OUTLET_NAME.startsWith('Veh Br-')) {
                return {
                    ...item,
                    OUTLET_NAME: item.OUTLET_NAME.replace('Veh Br-', 'PSSB ')
                };
            }
            return item;
        });

        console.log("[" + new Date().toISOString().replace('T', ' ').substring(0, 19) + "] success (" + duration + "ms): /api/booking/mnt_outletModelResult Params: " + JSON.stringify(req.query));
        res.status(200).json({
            success: true,
            count: updatedRecords.length,
            data: updatedRecords
        });
    } catch (err) {
        res.status(500).json({
            success: false,
            message: 'Database query execution failed',
            error: err.message
        });
    }
});


// end BMA (PRIME-GO) query

module.exports = router;