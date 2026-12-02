const {DISCORD_BOT_TOKEN,DISCORD_APPLICATION_ID,DISCORD_GUILD_ID}=process.env;
if(!DISCORD_BOT_TOKEN||!/^\d{17,20}$/.test(DISCORD_APPLICATION_ID??"")||!/^\d{17,20}$/.test(DISCORD_GUILD_ID??"")) throw new Error("Missing configuration");
const response=await fetch("https://discord.com/api/v10/applications/"+DISCORD_APPLICATION_ID+"/guilds/"+DISCORD_GUILD_ID+"/commands",{method:"POST",headers:{Authorization:"Bot "+DISCORD_BOT_TOKEN,"Content-Type":"application/json"},body:JSON.stringify({name:"navcore-panel",description:"Publish the NAVCORE request panel",type:1,default_member_permissions:"8"})});
if(!response.ok)throw new Error("Discord command registration failed: "+response.status);
console.log("NAVCORE panel command registered.");
