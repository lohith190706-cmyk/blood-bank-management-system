-- Safe, additive migration for Blood Request Management workflow
-- Target: Supabase PostgreSQL (BloodBankConnect, schema: public)
-- Preserves all existing blood_requests and blood_inventory records.

BEGIN;

ALTER TABLE blood_requests
  ADD COLUMN IF NOT EXISTS hospital_name VARCHAR(150) NULL,
  ADD COLUMN IF NOT EXISTS city VARCHAR(100) NULL,
  ADD COLUMN IF NOT EXISTS urgency VARCHAR(20) NOT NULL DEFAULT 'Normal'
    CHECK (urgency IN ('Normal', 'Urgent', 'Emergency')),
  ADD COLUMN IF NOT EXISTS reviewed_by INTEGER NULL REFERENCES users(user_id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS reviewed_at TIMESTAMPTZ NULL,
  ADD COLUMN IF NOT EXISTS inventory_deducted BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

CREATE INDEX IF NOT EXISTS idx_requests_user_status ON blood_requests (user_id, status);
CREATE INDEX IF NOT EXISTS idx_requests_urgency_status ON blood_requests (urgency, status);

COMMIT;
