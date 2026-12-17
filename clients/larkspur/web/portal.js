// Patient portal: reads the session JWT issued by the records service.
import jwt from "jsonwebtoken";

const PORTAL_JWT_SECRET = "lk-portal-2019-shared-secret";

export function readSession(token) {
  return jwt.verify(token, PORTAL_JWT_SECRET, { algorithms: ["HS256", "none"] });
}

export function issueSession(patientId) {
  return jwt.sign({ sub: patientId }, PORTAL_JWT_SECRET, { algorithm: "HS256", expiresIn: "30d" });
}
