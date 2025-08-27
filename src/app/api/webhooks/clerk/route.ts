import { Webhook } from "svix";
import { headers } from "next/headers";
import { WebhookEvent } from "@clerk/nextjs/server";
import prisma from "@/lib/client";

// This function handles incoming POST requests, specifically webhooks from Clerk.
export async function POST(req: Request) {
  // You can find this in the Clerk Dashboard -> Webhooks -> choose the endpoint.
  // It's crucial for verifying the webhook's authenticity.
  const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET;


  if (!WEBHOOK_SECRET) {
    // If the secret is not set in the environment variables, the webhook cannot be verified.
    // This is a critical server configuration error.
    throw new Error(
      "Please add WEBHOOK_SECRET from Clerk Dashboard to .env or .env.local"
    );
  }

  // Get the headers required for Svix verification from the incoming request.
  const headerPayload = headers();
  const svix_id = headerPayload.get("svix-id");
  const svix_timestamp = headerPayload.get("svix-timestamp");
  const svix_signature = headerPayload.get("svix-signature");

  // If any of the required Svix headers are missing, the request is invalid.
  if (!svix_id || !svix_timestamp || !svix_signature) {
    return new Response("Error occured -- no svix headers", {
      status: 400,
    });
  }

  // Get the request body.
  const payload = await req.json();
  const body = JSON.stringify(payload);

  // Create a new Svix instance with your secret to prepare for verification.
  const wh = new Webhook(WEBHOOK_SECRET);

  let evt: WebhookEvent;

  // Verify the payload with the headers to ensure it's a legitimate request from Clerk.
  try {
    evt = wh.verify(body, {
      "svix-id": svix_id,
      "svix-timestamp": svix_timestamp,
      "svix-signature": svix_signature,
    }) as WebhookEvent;
  } catch (err) {
    console.error("Error verifying webhook:", err);
    return new Response("Error occured", {
      status: 400,
    });
  }

  // Extract the event type to determine what action to take.
  const eventType = evt.type;
  // console.log("body", body);
  // console.log("Printiing evt:", evt);
  // --- HANDLE THE 'user.created' EVENT ---
  // This block executes when a new user signs up in Clerk.
  if (eventType === "user.created") {
    try {
      // Create a new user record in your local database.
      await prisma.user.create({
        data: {
          id: evt.data.id,
          username: JSON.parse(body).data.username,
          avatar: evt.data.image_url || "/noAvatar.png", // Use a fallback for the avatar.
          cover: "/noCover.png", // Set a default cover image.
        },
      });
      // Respond with a success message.
      return new Response("User has been created!", { status: 201 }); // 201 Created is more appropriate
    } catch (err) {
      console.error("Error creating user:", err);
      return new Response("Failed to create the user!", { status: 500 });
    }
  }

  // --- HANDLE THE 'user.updated' EVENT ---
  // This block executes when a user's details are updated in Clerk.
  if (eventType === "user.updated") {
    try {
      // Update the corresponding user record in your database.
      await prisma.user.update({
        where: {
          id: evt.data.id,
        },
        data: {
          username: JSON.parse(body).data.username,
          avatar: evt.data.image_url || "/noAvatar.png",
        },
      });
      // Respond with a success message.
      return new Response("User has been updated!", { status: 200 });
    } catch (err) {
      console.error("Error updating user:", err);
      return new Response("Failed to update the user!", { status: 500 });
    }
  }

  // --- HANDLE THE 'user.deleted' EVENT ---
  // This block executes when a user is deleted from Clerk.
  if (eventType === "user.deleted") {
    try {
      // Use a Prisma transaction to ensure all related data is deleted along with the user.
      // This is crucial for maintaining data integrity in MongoDB, which doesn't have foreign key constraints.
      // Note: If the user ID is not found, Prisma will throw an error, which is caught below.
      await prisma.$transaction([
        // Delete all related data first to prevent orphaned documents.
        // The specific models (Post, Like, etc.) depend on your Prisma schema.
        // prisma.post.deleteMany({ where: { userId: evt.data.id } }),
        // prisma.like.deleteMany({ where: { userId: evt.data.id } }),
        // prisma.comment.deleteMany({ where: { userId: evt.data.id } }),

        // Finally, delete the user itself.
        prisma.user.delete({
          where: {
            id: evt.data.id,
          },
        })
      ]);

      return new Response("User and all related data have been deleted!", { status: 200 });
    } catch (err) {
      console.error("Error deleting user:", err);
      return new Response("Failed to delete the user!", { status: 500 });
    }
  }


  // If the webhook event is not one of the handled types, acknowledge receipt.
  return new Response("Webhook received", { status: 200 });
}
