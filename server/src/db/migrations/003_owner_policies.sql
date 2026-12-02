-- At most one live owner at any time. Ownership transfer demotes the old owner
-- before promoting the new one, inside one transaction.
CREATE UNIQUE INDEX users_single_owner ON users ((true))
  WHERE role = 'OWNER' AND status <> 'DEACTIVATED';

-- The owner holds every HR power, so the HR row-level-security policies include OWNER.
DROP POLICY missions_hr_all ON missions;
CREATE POLICY missions_hr_all ON missions FOR ALL
  USING (app_role() IN ('HR', 'OWNER')) WITH CHECK (app_role() IN ('HR', 'OWNER'));

DROP POLICY schedule_hr_all ON schedule_entries;
CREATE POLICY schedule_hr_all ON schedule_entries FOR ALL
  USING (app_role() IN ('HR', 'OWNER')) WITH CHECK (app_role() IN ('HR', 'OWNER'));
