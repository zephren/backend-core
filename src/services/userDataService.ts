import { getRepository } from "../db";
import { UserData } from "../db/schema";

type UserDataUpdateFunction = (data: any) => Promise<void>;
type UserDataEnricherFunction = (
  userId: number,
  basePayload: any,
) => Promise<any>;

/**
 * Fetches a user data record by user ID, returning null if missing or invalid.
 */
export async function findUserData(
  userId: number | string,
): Promise<UserData | null> {
  if (userId === undefined || userId === null || userId === "") {
    return null;
  }

  const numericUserId = typeof userId === "number" ? userId : Number(userId);
  if (Number.isNaN(numericUserId)) {
    return null;
  }

  const dataRepo = getRepository(UserData);
  const record = await dataRepo.findOne({
    where: { userId: numericUserId },
  });

  return record ?? null;
}

/**
 * Updates or inserts user data for a given user ID.
 * UserData is kept strictly for user-level preferences (e.g. properties).
 */
export async function setUserData(
  userId: number | string,
  data: Record<string, unknown>,
) {
  const numericUserId = typeof userId === "number" ? userId : Number(userId);

  if (Number.isNaN(numericUserId)) {
    throw new Error("Invalid userId: must be a valid number");
  }

  const dataRepo = getRepository(UserData);
  const now = new Date();

  let record = await findUserData(numericUserId);

  if (record) {
    record.data = data;
    record.updatedAt = now;
    await dataRepo.save(record);
  } else {
    record = dataRepo.create({
      userId: numericUserId,
      data,
      createdAt: now,
      updatedAt: now,
    });
    await dataRepo.save(record);
  }

  return {
    userId: numericUserId,
    data: record.data,
    updatedAt: record.updatedAt,
  };
}

/**
 * Service coordinating UserData retrieval, host-injected initialization/migration hooks,
 * and response payload enrichment (such as attaching user workspaces).
 */
export class UserDataService {
  userDataUpdateFunction: UserDataUpdateFunction = () => {
    throw new Error("userDataUpdateFunction not set");
  };
  userDataEnricherFunction?: UserDataEnricherFunction;

  setUserDataUpdateFunction(userDataUpdateFunction: UserDataUpdateFunction) {
    this.userDataUpdateFunction = userDataUpdateFunction;
  }

  setUserDataEnricherFunction(
    userDataEnricherFunction?: UserDataEnricherFunction,
  ) {
    this.userDataEnricherFunction = userDataEnricherFunction;
  }

  async findUserData(userId: number | string): Promise<UserData | null> {
    return findUserData(userId);
  }

  async getUserData(userId: number): Promise<UserData> {
    const userData = await findUserData(userId);

    if (!userData) {
      throw new Error("No UserData found for user");
    }

    return userData;
  }

  async setUserData(
    userId: number | string,
    data: Record<string, unknown>,
  ) {
    return setUserData(userId, data);
  }

  async updateUserData(userData: UserData) {
    await this.userDataUpdateFunction(userData);
  }

  async enrichResponse(userId: number, basePayload: any): Promise<any> {
    if (this.userDataEnricherFunction) {
      return await this.userDataEnricherFunction(userId, basePayload);
    }
    return basePayload;
  }
}

export const userDataService = new UserDataService();
